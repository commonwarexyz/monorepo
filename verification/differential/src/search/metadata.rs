//! `Metadata<_, u64, VecU64>` under the crash search.
//!
//! The promise, from the docs: `Metadata::sync` "Atomically commit[s] the current state", and a
//! value "will not be persisted until [Self::sync] is called". So an open after a crash returns
//! the entries of the last commit that returned Ok, or of a commit that started after it (one in
//! flight, one whose handle was not awaited, one that failed). `destroy` adds the empty store.
//!
//! ```text
//!  call                         promise (the maps an open may return)
//!  init -> Ok(m)                {m}
//!  commit starts with map c     add c          sync, put_sync, upsert_sync, start_sync
//!  commit c returns Ok          {c} and every commit started after c
//!  destroy starts / returns Ok  add {} / {{}}
//! ```
//!
//! Keys come from {0, 1, 2, 3} and the free parameter p, values from {0, 1, 2, 3}.

use super::{Component, Format, Probe, Verdict, probe::Key};
use commonware_runtime::Handle;
use commonware_storage::metadata::{Config, Metadata};
use commonware_utils::{TestRng, sequence::VecU64};
use rand::RngExt as _;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    sync::{Arc, Mutex},
};

/// The partition of the store.
const PARTITION: &str = "meta";

/// A key: small, or the free parameter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum K {
    Small(u64),
    Free,
}

/// A public call on the store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Op {
    Put(K, u64),
    Remove(K),
    Sync,
    PutSync(K, u64),
    /// upsert with a closure that adds to the value it finds (V::default() for a new key).
    Upsert(K, u64),
    UpsertSync(K, u64),
    Clear,
    Get(K),
    /// get_mut, then a write through the reference.
    GetMut(K, u64),
    Keys,
    /// retain the entries whose key and value differ in parity, or agree.
    Retain(bool),
    StartSync,
    /// The await of the last started sync's handle.
    Await,
    Destroy,
}

/// Sessions of calls, each after an open.
#[derive(Clone, Debug)]
pub(crate) struct Script(Vec<Vec<Op>>);

type Map = BTreeMap<u64, u64>;

/// The maps an open may return.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Promise(BTreeSet<Map>);

impl Default for Promise {
    fn default() -> Self {
        Self(BTreeSet::from([Map::new()]))
    }
}

pub(crate) struct Meta;

impl Meta {
    /// Three commits whose last one shrinks the copy that holds the free key p: v1 {1: 1, 2: 2,
    /// p: 3} goes to the right copy, v2 {1: 1, 2: 2} to the left one, v3 {1: 5} to the right
    /// one, over v1. A resize of v3's commit stopped inside v1's old tail can leave a copy that
    /// verifies.
    pub(crate) fn shrink_script() -> Script {
        Script(vec![vec![
            Op::Put(K::Small(1), 1),
            Op::Put(K::Small(2), 2),
            Op::Put(K::Free, 3),
            Op::Sync,
            Op::Remove(K::Free),
            Op::Sync,
            Op::Remove(K::Small(2)),
            Op::Put(K::Small(1), 5),
            Op::Sync,
        ]])
    }
}

fn cfg() -> Config<()> {
    Config {
        partition: PARTITION.into(),
        codec_config: (),
    }
}

fn key(k: K, p: u64) -> u64 {
    match k {
        K::Small(x) => x,
        K::Free => p,
    }
}

fn entries<E: commonware_storage::Context>(m: &Metadata<E, u64, VecU64>) -> Map {
    m.keys()
        .map(|k| (*k, u64::from(*m.get(k).expect("listed key"))))
        .collect()
}

fn keep(k: u64, v: u64, parity: bool) -> bool {
    ((k ^ v) & 1 == 1) == parity
}

/// The commits started since the last one known to be durable, oldest first, with ids.
struct Commits {
    list: Vec<(u64, Map)>,
    next: u64,
    shared: Arc<Mutex<Promise>>,
}

impl Commits {
    fn publish(&self) {
        *self.shared.lock().unwrap() = Promise(self.list.iter().map(|(_, m)| m.clone()).collect());
    }

    fn reset(&mut self, m: Map) {
        self.list = vec![(self.next, m)];
        self.next += 1;
        self.publish();
    }

    fn start(&mut self, m: Map) -> u64 {
        let id = self.next;
        self.next += 1;
        self.list.push((id, m));
        self.publish();
        id
    }

    fn done(&mut self, id: u64) {
        if let Some(i) = self.list.iter().position(|(x, _)| *x == id) {
            self.list.drain(..i);
            self.publish();
        }
    }
}

impl Component for Meta {
    type Script = Script;
    type Promise = Promise;
    const NAME: &'static str = "metadata";

    fn script(rng: &mut TestRng) -> Script {
        let sessions = rng.random_range(1..3usize);
        Script(
            (0..sessions)
                .map(|_| {
                    let mut ops = Vec::new();
                    for _ in 0..rng.random_range(3..13usize) {
                        let k = if rng.random_range(0..5u32) == 0 {
                            K::Free
                        } else {
                            K::Small(rng.random_range(0..4))
                        };
                        let v = rng.random_range(0..4u64);
                        ops.push(match rng.random_range(0..100u32) {
                            0..25 => Op::Put(k, v),
                            25..35 => Op::Remove(k),
                            35..55 => Op::Sync,
                            55..63 => Op::PutSync(k, v),
                            63..68 => Op::Upsert(k, v),
                            68..72 => Op::UpsertSync(k, v),
                            72..75 => Op::Clear,
                            75..78 => Op::Get(k),
                            78..83 => Op::GetMut(k, v),
                            83..85 => Op::Keys,
                            85..88 => Op::Retain(rng.random_bool(0.5)),
                            88..93 => Op::StartSync,
                            93..98 => Op::Await,
                            _ => {
                                ops.push(Op::Destroy);
                                break;
                            }
                        });
                    }
                    ops
                })
                .collect(),
        )
    }

    fn sessions(s: &Script) -> usize {
        s.0.len()
    }

    fn free(s: &Script) -> bool {
        s.0.iter().flatten().any(|op| match op {
            Op::Put(k, _)
            | Op::Remove(k)
            | Op::PutSync(k, _)
            | Op::Upsert(k, _)
            | Op::UpsertSync(k, _)
            | Op::Get(k)
            | Op::GetMut(k, _) => *k == K::Free,
            _ => false,
        })
    }

    async fn session(probe: Probe, s: &Script, i: usize, p: u64, promise: Arc<Mutex<Promise>>) {
        let Ok(mut m) = Metadata::<_, u64, VecU64>::init(probe, cfg()).await else {
            return;
        };
        let mut map = entries(&m);
        let mut commits = Commits {
            list: Vec::new(),
            next: 0,
            shared: promise,
        };
        commits.reset(map.clone());
        let mut started: Option<(Handle<()>, u64)> = None;
        for op in &s.0[i] {
            match *op {
                Op::Put(k, v) => {
                    m.put(key(k, p), VecU64::from(v));
                    map.insert(key(k, p), v);
                }
                Op::Remove(k) => {
                    m.remove(&key(k, p));
                    map.remove(&key(k, p));
                }
                Op::Sync => {
                    let id = commits.start(map.clone());
                    let Ok(next) = m.sync().await else { return };
                    m = next;
                    commits.done(id);
                }
                Op::PutSync(k, v) => {
                    map.insert(key(k, p), v);
                    let id = commits.start(map.clone());
                    let Ok(next) = m.put_sync(key(k, p), VecU64::from(v)).await else {
                        return;
                    };
                    m = next;
                    commits.done(id);
                }
                Op::Upsert(k, x) => {
                    m.upsert(key(k, p), |v| {
                        *v = VecU64::from(u64::from(*v).wrapping_add(x))
                    });
                    let e = map.entry(key(k, p)).or_insert(0);
                    *e = e.wrapping_add(x);
                }
                Op::UpsertSync(k, x) => {
                    let e = map.entry(key(k, p)).or_insert(0);
                    *e = e.wrapping_add(x);
                    let id = commits.start(map.clone());
                    let Ok(next) = m
                        .upsert_sync(key(k, p), |v| {
                            *v = VecU64::from(u64::from(*v).wrapping_add(x))
                        })
                        .await
                    else {
                        return;
                    };
                    m = next;
                    commits.done(id);
                }
                Op::Clear => {
                    m.clear();
                    map.clear();
                }
                Op::Get(k) => {
                    let _ = m.get(&key(k, p));
                }
                Op::GetMut(k, v) => {
                    if let Some(x) = m.get_mut(&key(k, p)) {
                        *x = VecU64::from(v);
                        map.insert(key(k, p), v);
                    }
                }
                Op::Keys => {
                    let _ = m.keys().count();
                }
                Op::Retain(parity) => {
                    m.retain(|k, v| keep(*k, u64::from(*v), parity));
                    map.retain(|k, v| keep(*k, *v, parity));
                }
                Op::StartSync => {
                    let id = commits.start(map.clone());
                    let Ok((next, h)) = m.start_sync().await else {
                        return;
                    };
                    m = next;
                    started = Some((h, id));
                }
                Op::Await => {
                    if let Some((h, id)) = started.take() {
                        if h.await.is_err() {
                            return;
                        }
                        commits.done(id);
                    }
                }
                Op::Destroy => {
                    commits.start(Map::new());
                    if m.destroy().await.is_ok() {
                        commits.reset(Map::new());
                    }
                    return;
                }
            }
            assert_eq!(entries(&m), map, "the store's entries follow the calls");
        }
    }

    async fn reopen(probe: Probe, _: &Script) {
        let _ = Metadata::<_, u64, VecU64>::init(probe, cfg()).await;
    }

    async fn check(probe: Probe, _: &Script, promise: &Promise) -> Verdict {
        match Metadata::<_, u64, VecU64>::init(probe, cfg()).await {
            Ok(m) => {
                let got = entries(&m);
                if promise.0.contains(&got) {
                    Verdict::Holds
                } else {
                    Verdict::Broken("lost", format!("the open returned {got:?}"))
                }
            }
            Err(e) => Verdict::Broken("open-error", format!("the open failed: {e}")),
        }
    }

    fn copy(key: &Key) -> bool {
        key.0 == PARTITION && (key.1 == b"left" || key.1 == b"right")
    }

    fn other(key: &Key) -> Key {
        let name: &[u8] = if key.1 == b"left" { b"right" } else { b"left" };
        (key.0.clone(), name.to_vec())
    }

    fn format(_: &Script, key: &Key) -> Format {
        if Self::copy(key) {
            Format::Copy
        } else {
            Format::Raw
        }
    }

    fn smaller(s: &Script) -> Vec<Script> {
        let mut out = Vec::new();
        for i in 0..s.0.len() {
            if s.0.len() > 1 {
                let mut t = s.0.clone();
                t.remove(i);
                out.push(Script(t));
            }
            for j in 0..s.0[i].len() {
                let mut t = s.0.clone();
                t[i].remove(j);
                out.push(Script(t));
            }
        }
        out
    }

    fn chain_session(s: &Script, i: usize, p: u64) -> Option<crate::storefn::Session> {
        use crate::storefn::ApiOp as A;
        Some(crate::storefn::Session::Meta(
            s.0[i]
                .iter()
                .map(|op| match *op {
                    Op::Put(k, v) => A::Put(key(k, p), v),
                    Op::Remove(k) => A::Remove(key(k, p)),
                    Op::Sync => A::Sync,
                    Op::PutSync(k, v) => A::PutSync(key(k, p), v),
                    Op::Upsert(k, x) => A::Upsert(key(k, p), x),
                    Op::UpsertSync(k, x) => A::UpsertSync(key(k, p), x),
                    Op::Clear => A::Clear,
                    Op::Get(k) => A::Get(key(k, p)),
                    Op::GetMut(k, v) => A::GetMut(key(k, p), v),
                    Op::Keys => A::Keys,
                    Op::Retain(b) => A::Retain(b),
                    Op::StartSync => A::StartSync,
                    Op::Await => A::Await,
                    Op::Destroy => A::Destroy,
                })
                .collect(),
        ))
    }

    fn flushes_pages(_: &Script, _: usize, _: &Promise) -> bool {
        false
    }

    fn show(s: &Script, p: u64) -> String {
        let mut out = String::new();
        for (i, ops) in s.0.iter().enumerate() {
            let _ = write!(out, "  session {i}: init");
            for op in ops {
                let k = |k: &K| match k {
                    K::Small(x) => x.to_string(),
                    K::Free => format!("{p:#x}"),
                };
                let t = match op {
                    Op::Put(a, v) => format!("put({}, {v})", k(a)),
                    Op::Remove(a) => format!("remove({})", k(a)),
                    Op::Sync => "sync".into(),
                    Op::PutSync(a, v) => format!("put_sync({}, {v})", k(a)),
                    Op::Upsert(a, x) => format!("upsert({}, +{x})", k(a)),
                    Op::UpsertSync(a, x) => format!("upsert_sync({}, +{x})", k(a)),
                    Op::Clear => "clear".into(),
                    Op::Get(a) => format!("get({})", k(a)),
                    Op::GetMut(a, v) => format!("get_mut({}) = {v}", k(a)),
                    Op::Keys => "keys".into(),
                    Op::Retain(b) => format!("retain(parity {b})"),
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
