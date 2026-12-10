//! The paged writer of the runtime (`utils::buffer::paged`) under the crash search.
//!
//! The promise, from the docs: appended bytes "are not durable until a sync completes
//! ([Writer::sync], or the handles returned by [Writer::start_sync] ...)", "an interrupted write
//! loses at most unsynced bytes", and `Recovery::truncate` "Durably retain[s] at most `size`
//! logical bytes". A session recovers the blob the way the interface states it (`Recovery::open`,
//! `recoverable_prefix_len` from 0, `truncate`, `Writer::from`), then appends and syncs.
//!
//! ```text
//!  must   the bytes every recovery returns first: those of the last completed sync
//!  may    every byte appended: a recovery returns a prefix of them ("garbage" else)
//! ```

use super::{Component, Format, Probe, Verdict, probe::Key};
use crate::driver::payload;
use commonware_runtime::{
    Handle, ReadOptions, Storage as _,
    buffer::paged::{CacheRef, Recovery, Writer},
};
use commonware_utils::TestRng;
use rand::RngExt as _;
use std::{
    fmt::Write as _,
    num::{NonZeroU16, NonZeroUsize},
    sync::{Arc, Mutex},
};

const PARTITION: &str = "paged";
const NAME: &[u8] = b"blob";

/// A public call on the writer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Op {
    Append(Vec<u8>),
    Sync,
    StartSync,
    Await,
}

/// A configuration and sessions: each recovers the blob, truncates it (to the recovered length
/// less a number of bytes), and calls the writer.
#[derive(Clone, Debug)]
pub(crate) struct Script {
    page_size: u16,
    capacity: usize,
    sessions: Vec<(u64, Vec<Op>)>,
}

/// What a recovery must return first, and what it may return at most.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct Promise {
    must: Vec<u8>,
    may: Vec<u8>,
}

pub(crate) struct Paged;

fn cache(s: &Script) -> CacheRef {
    CacheRef::new(
        NonZeroU16::new(s.page_size).expect("page size"),
        NonZeroUsize::new(4).expect("pages"),
    )
}

/// Recover the blob: open, scan from 0, truncate to the scanned length less `back` bytes.
async fn recover(
    probe: Probe,
    s: &Script,
    back: u64,
    promise: Option<&Arc<Mutex<Promise>>>,
) -> Result<Writer<super::probe::ProbeBlob>, String> {
    let (blob, size) = probe
        .open(PARTITION, NAME)
        .await
        .map_err(|e| format!("open: {e}"))?;
    let r = Recovery::open(blob, size, s.capacity, cache(s))
        .await
        .map_err(|e| format!("Recovery::open: {e}"))?;
    let n = r
        .recoverable_prefix_len(
            0,
            NonZeroUsize::new(64).expect("buffer"),
            ReadOptions::default(),
        )
        .await
        .map_err(|e| format!("recoverable_prefix_len: {e}"))?;
    let to = n.saturating_sub(back);
    if let Some(shared) = promise {
        let mut p = shared.lock().unwrap();
        let keep = p.must.len().min(to as usize);
        p.must.truncate(keep);
    }
    let r = r.truncate(to).await.map_err(|e| format!("truncate: {e}"))?;
    Ok(Writer::from(r))
}

async fn contents(w: &Writer<super::probe::ProbeBlob>) -> Result<Vec<u8>, String> {
    let n = w.size();
    let mut out = Vec::new();
    if n > 0 {
        w.read_at(0, n as usize)
            .await
            .map_err(|e| format!("read_at: {e}"))?
            .for_each_chunk(|c| out.extend_from_slice(c));
    }
    Ok(out)
}

impl Component for Paged {
    type Script = Script;
    type Promise = Promise;
    const NAME: &'static str = "paged";

    fn script(rng: &mut TestRng) -> Script {
        let page_size = [1u16, 2, 3, 5, 8, 13, 16, 32][rng.random_range(0..8usize)];
        let ps = usize::from(page_size);
        Script {
            page_size,
            capacity: rng.random_range(0..4 * ps + 2),
            sessions: (0..rng.random_range(1..4usize))
                .map(|_| {
                    let back = if rng.random_range(0..4u32) == 0 {
                        rng.random_range(1..8)
                    } else {
                        0
                    };
                    let ops = (0..rng.random_range(1..9usize))
                        .map(|_| match rng.random_range(0..10u32) {
                            0..5 => {
                                let n = rng.random_range(0..3 * ps + 2);
                                Op::Append(payload(rng, n))
                            }
                            5..7 => Op::Sync,
                            7 | 8 => Op::StartSync,
                            _ => Op::Await,
                        })
                        .collect();
                    (back, ops)
                })
                .collect(),
        }
    }

    fn sessions(s: &Script) -> usize {
        s.sessions.len()
    }

    fn free(_: &Script) -> bool {
        false
    }

    async fn session(probe: Probe, s: &Script, i: usize, _p: u64, promise: Arc<Mutex<Promise>>) {
        let (back, ops) = &s.sessions[i];
        let Ok(mut w) = recover(probe, s, *back, Some(&promise)).await else {
            return;
        };
        let Ok(mut content) = contents(&w).await else {
            return;
        };
        *promise.lock().unwrap() = Promise {
            must: content.clone(),
            may: content.clone(),
        };
        let mut started: Option<(Handle<()>, Vec<u8>)> = None;
        for op in ops {
            match op {
                Op::Append(b) => {
                    promise.lock().unwrap().may.extend_from_slice(b);
                    let Ok((next, _)) = w.append(b).await else {
                        return;
                    };
                    w = next;
                    content.extend_from_slice(b);
                }
                Op::Sync => {
                    let Ok(next) = w.sync().await else { return };
                    w = next;
                    promise.lock().unwrap().must = content.clone();
                }
                Op::StartSync => {
                    let Ok((next, h)) = w.start_sync().await else {
                        return;
                    };
                    w = next;
                    started = Some((h, content.clone()));
                }
                Op::Await => {
                    if let Some((h, at)) = started.take() {
                        if h.await.is_err() {
                            return;
                        }
                        let mut p = promise.lock().unwrap();
                        if p.must.len() < at.len() {
                            p.must = at;
                        }
                    }
                }
            }
            assert_eq!(
                w.size(),
                content.len() as u64,
                "the writer's size follows the calls"
            );
        }
    }

    async fn reopen(probe: Probe, s: &Script) {
        let _ = recover(probe, s, 0, None).await;
    }

    async fn check(probe: Probe, s: &Script, promise: &Promise) -> Verdict {
        let w = match recover(probe, s, 0, None).await {
            Ok(w) => w,
            Err(e) => return Verdict::Broken("open-error", format!("the recovery failed: {e}")),
        };
        let got = match contents(&w).await {
            Ok(c) => c,
            Err(e) => return Verdict::Broken("open-error", format!("the read failed: {e}")),
        };
        if !got.starts_with(&promise.must) {
            return Verdict::Broken(
                "lost",
                format!("recovered {} bytes {}", got.len(), crate::hex(&got)),
            );
        }
        if !promise.may.starts_with(&got) {
            return Verdict::Broken(
                "garbage",
                format!("recovered {} bytes {}", got.len(), crate::hex(&got)),
            );
        }
        Verdict::Holds
    }

    fn copy(_: &Key) -> bool {
        false
    }

    fn other(key: &Key) -> Key {
        key.clone()
    }

    fn format(s: &Script, key: &Key) -> Format {
        if key.0 == PARTITION && key.1 == NAME {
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
        }
        out
    }

    fn chain_session(_: &Script, _: usize, _: u64) -> Option<crate::storefn::Session> {
        None
    }

    fn flushes_pages(_: &Script, _: usize, _: &Promise) -> bool {
        true
    }

    fn show(s: &Script, _p: u64) -> String {
        let mut out = format!("  page_size {}, capacity {}\n", s.page_size, s.capacity);
        for (i, (back, ops)) in s.sessions.iter().enumerate() {
            let _ = write!(out, "  session {i}: recover, truncate(scanned - {back})");
            for op in ops {
                let t = match op {
                    Op::Append(b) => format!("append({})", crate::hex(b)),
                    Op::Sync => "sync".into(),
                    Op::StartSync => "start_sync".into(),
                    Op::Await => "await".into(),
                };
                let _ = write!(out, ", {t}");
            }
            out.push('\n');
        }
        out
    }
}
