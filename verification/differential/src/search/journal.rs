//! The fixed journal (`journal::contiguous::fixed::Journal` with `u64` items) under the crash
//! search.
//!
//! The promise, from the docs: `commit` and `sync` "Durably persist[s] the current state", the
//! handle of `start_sync` "guarantees state appended before this call survives a crash", and
//! data readable when `init` returns survives (`Storage`, Durability). `prune` "may NOT be atomic"
//! but leaves no gap. `init_at_size`: after a crash during it the journal "is either still in its
//! prior state, or has bounds size..size". `destroy`: "reopening either recovers the journal
//! normally or creates an empty journal at position zero".
//!
//! ```text
//!  alternative       an open must return bounds b..e and items such that
//!  durable lo..hi    e >= hi, b <= the highest prune target issued since (at least lo), and
//!                    every position of max(b, lo)..hi holds the value it held at that point
//!  exact t           b = e = t (an init_at_size(t) or a destroy, t = 0, in flight)
//!  every position    b..e holds a value that was appended at that position since the last
//!                    open that returned a size at or below it ("garbage" else)
//! ```
//!
//! An open that returns size e drops every append at e or later: a later open may return a
//! value there only if a call after that open appended it. An `init_at_size` or a `destroy` that
//! returns drops every append.

use super::{Component, Format, Probe, Verdict, probe::Key};
use commonware_runtime::{Handle, buffer::paged::CacheRef};
use commonware_storage::journal::contiguous::{
    Contiguous as _, Many,
    fixed::{Config, Journal},
};
use commonware_utils::TestRng;
use rand::RngExt as _;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    num::{NonZeroU16, NonZeroU64, NonZeroUsize},
    sync::{Arc, Mutex},
};

/// The partition prefix, the partition of the data blobs, and the partition of the checkpoint
/// store.
const PREFIX: &str = "j";
const BLOBS: &str = "j-blobs";
const CHECKPOINT: &str = "j-metadata";

/// The target of an `init_at_size`: small, or the free parameter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum T {
    Small(u64),
    Free,
}

/// How a session opens the journal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Opener {
    Init,
    AtSize(T),
}

/// A public call on the journal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Op {
    Append(u64),
    AppendMany(Vec<u64>),
    Sync,
    Commit,
    /// prune to the size minus this many items.
    Prune(u64),
    StartSync,
    Await,
    Destroy,
}

/// A configuration and sessions of calls, each after an open.
#[derive(Clone, Debug)]
pub(crate) struct Script {
    items_per_blob: u64,
    page_size: u16,
    write_buffer: usize,
    replay_buffer: usize,
    sessions: Vec<(Opener, Vec<Op>)>,
}

/// One state an open may return.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Alt {
    lo: u64,
    hi: u64,
    /// The value of each position of lo..hi, or None for any value appended there.
    values: Vec<Option<u64>>,
    start_max: u64,
    exact: Option<u64>,
}

/// The states an open may return, and every value appended at each position.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Promise {
    alts: Vec<Alt>,
    ever: BTreeMap<u64, BTreeSet<u64>>,
}

impl Default for Promise {
    fn default() -> Self {
        Self {
            alts: vec![Alt {
                lo: 0,
                hi: 0,
                values: Vec::new(),
                start_max: 0,
                exact: None,
            }],
            ever: BTreeMap::new(),
        }
    }
}

pub(crate) struct Jour;

fn config(s: &Script) -> Config {
    let page_size = NonZeroU16::new(s.page_size).expect("page size");
    Config {
        partition: PREFIX.into(),
        items_per_blob: NonZeroU64::new(s.items_per_blob).expect("items per blob"),
        page_cache: CacheRef::new(page_size, NonZeroUsize::new(4).expect("pages")),
        write_buffer: NonZeroUsize::new(s.write_buffer).expect("write buffer"),
        replay_buffer: NonZeroUsize::new(s.replay_buffer).expect("replay buffer"),
    }
}

fn target(t: T, p: u64) -> u64 {
    match t {
        T::Small(x) => x,
        T::Free => p,
    }
}

/// The session's view of the journal: bounds and items (None for an item recovered by the open,
/// whose value the session does not read), and the promise it publishes.
struct View {
    start: u64,
    items: Vec<Option<u64>>,
    promise: Promise,
    shared: Arc<Mutex<Promise>>,
}

impl View {
    fn end(&self) -> u64 {
        self.start + self.items.len() as u64
    }

    fn publish(&self) {
        *self.shared.lock().unwrap() = self.promise.clone();
    }

    /// Every item of the view is durable now.
    fn durable(&mut self) {
        self.promise.alts = vec![Alt {
            lo: self.start,
            hi: self.end(),
            values: self.items.clone(),
            start_max: self.start,
            exact: None,
        }];
        self.publish();
    }

    fn appending(&mut self, xs: &[u64]) {
        // An append in flight may land: its values are possible at their positions.
        let e = self.end();
        for (i, x) in xs.iter().enumerate() {
            self.promise
                .ever
                .entry(e + i as u64)
                .or_default()
                .insert(*x);
        }
        self.publish();
    }
}

async fn read_all<E: commonware_storage::Context>(j: &Journal<E, u64>) -> Result<Vec<u64>, String> {
    let mut out = Vec::new();
    for pos in j.pruning_boundary()..j.size() {
        out.push(j.read(pos).await.map_err(|e| format!("read {pos}: {e}"))?);
    }
    Ok(out)
}

impl Component for Jour {
    type Script = Script;
    type Promise = Promise;
    const NAME: &'static str = "journal";

    fn script(rng: &mut TestRng) -> Script {
        let sessions = rng.random_range(1..4usize);
        Script {
            items_per_blob: [1, 2, 4][rng.random_range(0..3usize)],
            page_size: [8, 16, 24, 40][rng.random_range(0..4usize)],
            write_buffer: rng.random_range(1..100),
            replay_buffer: rng.random_range(1..100),
            sessions: (0..sessions)
                .map(|_| {
                    let opener = match rng.random_range(0..4u32) {
                        0 => Opener::AtSize(if rng.random_bool(0.5) {
                            T::Free
                        } else {
                            T::Small(rng.random_range(0..12))
                        }),
                        _ => Opener::Init,
                    };
                    let mut ops = Vec::new();
                    for _ in 0..rng.random_range(1..9usize) {
                        ops.push(match rng.random_range(0..100u32) {
                            0..35 => Op::Append(rng.random_range(0..4)),
                            35..42 => Op::AppendMany(
                                (0..rng.random_range(1..4))
                                    .map(|_| rng.random_range(0..4))
                                    .collect(),
                            ),
                            42..57 => Op::Sync,
                            57..72 => Op::Commit,
                            72..80 => Op::Prune(rng.random_range(0..6)),
                            80..88 => Op::StartSync,
                            88..97 => Op::Await,
                            _ => {
                                ops.push(Op::Destroy);
                                break;
                            }
                        });
                    }
                    (opener, ops)
                })
                .collect(),
        }
    }

    fn sessions(s: &Script) -> usize {
        s.sessions.len()
    }

    fn free(s: &Script) -> bool {
        s.sessions
            .iter()
            .any(|(o, _)| *o == Opener::AtSize(T::Free))
    }

    async fn session(probe: Probe, s: &Script, i: usize, p: u64, promise: Arc<Mutex<Promise>>) {
        let (opener, ops) = &s.sessions[i];
        let current = promise.lock().unwrap().clone();
        let mut v = View {
            start: 0,
            items: Vec::new(),
            promise: current,
            shared: promise,
        };
        let opened = match opener {
            Opener::Init => Journal::<_, u64>::init(probe, config(s)).await,
            Opener::AtSize(t) => {
                let t = target(*t, p);
                v.promise.alts.push(Alt {
                    lo: t,
                    hi: t,
                    values: Vec::new(),
                    start_max: t,
                    exact: Some(t),
                });
                v.publish();
                Journal::<_, u64>::init_at_size(probe, config(s), t).await
            }
        };
        let Ok(mut j) = opened else { return };
        v.start = j.pruning_boundary();
        v.items = vec![None; (j.size() - v.start) as usize];
        match opener {
            Opener::Init => v.promise.ever.retain(|pos, _| *pos < j.size()),
            Opener::AtSize(_) => v.promise.ever.clear(),
        }
        v.durable();
        let mut started: Option<(Handle<()>, u64, Vec<Option<u64>>)> = None;
        for op in ops {
            match op {
                Op::Append(x) => {
                    v.appending(&[*x]);
                    let Ok((next, _)) = j.append(x).await else {
                        return;
                    };
                    j = next;
                    v.items.push(Some(*x));
                }
                Op::AppendMany(xs) => {
                    v.appending(xs);
                    let Ok((next, _)) = j.append_many(Many::Flat(xs)).await else {
                        return;
                    };
                    j = next;
                    v.items.extend(xs.iter().map(|x| Some(*x)));
                }
                Op::Sync => {
                    let Ok(next) = j.sync().await else { return };
                    j = next;
                    v.durable();
                }
                Op::Commit => {
                    let Ok(next) = j.commit().await else { return };
                    j = next;
                    v.durable();
                }
                Op::Prune(back) => {
                    let to = v.end().saturating_sub(*back);
                    for a in &mut v.promise.alts {
                        a.start_max = a.start_max.max(to);
                    }
                    v.publish();
                    let Ok((next, _)) = j.prune(to).await else {
                        return;
                    };
                    j = next;
                    let b = j.pruning_boundary();
                    let drop = (b.saturating_sub(v.start) as usize).min(v.items.len());
                    v.items.drain(..drop);
                    v.start = b.max(v.start);
                }
                Op::StartSync => {
                    let Ok((next, h)) = j.start_sync().await else {
                        return;
                    };
                    j = next;
                    started = Some((h, v.start, v.items.clone()));
                }
                Op::Await => {
                    if let Some((h, start, items)) = started.take() {
                        if h.await.is_err() {
                            return;
                        }
                        let hi = start + items.len() as u64;
                        if v.promise.alts.len() == 1 && v.promise.alts[0].hi < hi {
                            // The values of lo..hi: the alternative's own below the start of the
                            // synced view (a prune since may have moved it), the view's from there.
                            let a = &mut v.promise.alts[0];
                            a.values = (a.lo..hi)
                                .map(|pos| match pos.checked_sub(start) {
                                    Some(x) => items[x as usize],
                                    None => a.values.get((pos - a.lo) as usize).copied().flatten(),
                                })
                                .collect();
                            a.hi = hi;
                            v.publish();
                        }
                    }
                }
                Op::Destroy => {
                    v.promise.alts.push(Alt {
                        lo: 0,
                        hi: 0,
                        values: Vec::new(),
                        start_max: 0,
                        exact: Some(0),
                    });
                    v.publish();
                    if j.destroy().await.is_ok() {
                        v.promise.alts = vec![Alt {
                            lo: 0,
                            hi: 0,
                            values: Vec::new(),
                            start_max: 0,
                            exact: None,
                        }];
                        v.promise.ever.clear();
                        v.publish();
                    }
                    return;
                }
            }
            assert_eq!(
                (j.pruning_boundary(), j.size()),
                (v.start, v.end()),
                "the journal's bounds follow the calls"
            );
        }
    }

    async fn reopen(probe: Probe, s: &Script) {
        let _ = Journal::<_, u64>::init(probe, config(s)).await;
    }

    async fn check(probe: Probe, s: &Script, promise: &Promise) -> Verdict {
        let j = match Journal::<_, u64>::init(probe, config(s)).await {
            Ok(j) => j,
            Err(e) => return Verdict::Broken("open-error", format!("the open failed: {e}")),
        };
        let (b, e) = (j.pruning_boundary(), j.size());
        let vals = match read_all(&j).await {
            Ok(v) => v,
            Err(msg) => return Verdict::Broken("lost", format!("bounds {b}..{e}, {msg}")),
        };
        for (i, x) in vals.iter().enumerate() {
            let pos = b + i as u64;
            if !promise.ever.get(&pos).is_some_and(|s| s.contains(x)) {
                return Verdict::Broken(
                    "garbage",
                    format!("bounds {b}..{e}: position {pos} holds {x}, never appended there"),
                );
            }
        }
        let holds = promise.alts.iter().any(|a| match a.exact {
            Some(t) => b == t && e == t,
            None => {
                e >= a.hi
                    && b <= a.start_max
                    && (b.max(a.lo)..a.hi).all(|pos| match a.values.get((pos - a.lo) as usize) {
                        Some(Some(x)) => vals.get((pos - b) as usize) == Some(x),
                        _ => true,
                    })
            }
        });
        if holds {
            Verdict::Holds
        } else {
            Verdict::Broken(
                "lost",
                format!("the open returned bounds {b}..{e}, items {vals:?}"),
            )
        }
    }

    fn copy(key: &Key) -> bool {
        key.0 == CHECKPOINT && (key.1 == b"left" || key.1 == b"right")
    }

    fn other(key: &Key) -> Key {
        let name: &[u8] = if key.1 == b"left" { b"right" } else { b"left" };
        (key.0.clone(), name.to_vec())
    }

    fn format(s: &Script, key: &Key) -> Format {
        if Self::copy(key) {
            Format::Copy
        } else if key.0 == BLOBS || key.0 == PREFIX {
            Format::Pages(u64::from(s.page_size))
        } else {
            Format::Raw
        }
    }

    fn smaller(s: &Script) -> Vec<Script> {
        let mut out = Vec::new();
        for i in 0..s.sessions.len() {
            if s.sessions.len() > 1 {
                let mut t = s.clone();
                t.sessions.remove(i);
                out.push(t);
            }
            for k in 0..s.sessions[i].1.len() {
                let mut t = s.clone();
                t.sessions[i].1.remove(k);
                out.push(t);
            }
            if s.sessions[i].0 != Opener::Init {
                let mut t = s.clone();
                t.sessions[i].0 = Opener::Init;
                out.push(t);
            }
        }
        out
    }

    fn chain_session(s: &Script, i: usize, p: u64) -> Option<crate::storefn::Session> {
        use crate::storefn::journal::{JStep, JournalCase};
        let (opener, ops) = &s.sessions[i];
        let at = match opener {
            Opener::Init => None,
            Opener::AtSize(t) => Some(target(*t, p)),
        };
        let steps = ops
            .iter()
            .map(|op| match op {
                Op::Append(x) => Some(JStep::Append(*x)),
                Op::AppendMany(xs) => Some(JStep::AppendMany(xs.clone())),
                Op::Sync => Some(JStep::Sync),
                Op::Commit => Some(JStep::Commit),
                Op::Prune(b) => Some(JStep::Prune(*b)),
                Op::StartSync => Some(JStep::StartSync),
                Op::Await => Some(JStep::Await),
                Op::Destroy => None,
            })
            .collect::<Option<Vec<_>>>()?;
        Some(crate::storefn::Session::Journal(JournalCase::scripted(
            (
                s.items_per_blob,
                s.page_size,
                s.write_buffer,
                s.replay_buffer,
            ),
            at,
            steps,
        )))
    }

    fn flushes_pages(s: &Script, i: usize, start: &Promise) -> bool {
        // The size the session opens at, then each append against the room of the tip page and
        // of the blob, as `storefn/journal.rs` draws its appends.
        let (opener, ops) = &s.sessions[i];
        let mut size = match opener {
            Opener::AtSize(T::Small(t)) => *t,
            Opener::AtSize(T::Free) => return true,
            Opener::Init => start.alts.iter().map(|a| a.hi).max().unwrap_or(0),
        };
        let ps = u64::from(s.page_size);
        for op in ops {
            let n = match op {
                Op::Append(_) => 1,
                // The chains keep the cases every mutant catch rests on: append_many has cases of
                // its own at the end of the async cases.
                Op::AppendMany(_) | Op::Destroy => return true,
                _ => 0,
            };
            if n == 0 {
                continue;
            }
            let in_blob = size % s.items_per_blob;
            let page_end = (in_blob * 8 / ps + 1) * ps;
            let room = ((page_end - in_blob * 8).saturating_sub(1) / 8)
                .min(s.items_per_blob - in_blob - 1);
            if n > room {
                return true;
            }
            size += n;
        }
        false
    }

    fn show(s: &Script, p: u64) -> String {
        let mut out = format!(
            "  items_per_blob {}, page_size {}, write_buffer {}, replay_buffer {}\n",
            s.items_per_blob, s.page_size, s.write_buffer, s.replay_buffer
        );
        for (i, (opener, ops)) in s.sessions.iter().enumerate() {
            let o = match opener {
                Opener::Init => "init".to_string(),
                Opener::AtSize(T::Small(t)) => format!("init_at_size({t})"),
                Opener::AtSize(T::Free) => format!("init_at_size({p})"),
            };
            let _ = write!(out, "  session {i}: {o}");
            for op in ops {
                let t = match op {
                    Op::Append(x) => format!("append({x})"),
                    Op::AppendMany(xs) => format!("append_many({xs:?})"),
                    Op::Sync => "sync".into(),
                    Op::Commit => "commit".into(),
                    Op::Prune(b) => format!("prune(size - {b})"),
                    Op::StartSync => "start_sync".into(),
                    Op::Await => "await".into(),
                    Op::Destroy => "destroy".into(),
                };
                let _ = write!(out, ", {t}");
            }
            out.push('\n');
        }
        out
    }
}
