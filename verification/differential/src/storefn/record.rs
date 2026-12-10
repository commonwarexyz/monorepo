//! A context that records every storage request the code under test issues.
//!
//! [Rec] wraps the deterministic context. Each storage call appends one entry when it is
//! issued and fills in the reply when it completes. The drop of a blob handle is the `close`
//! request of the Lean model. Clock and metrics calls go to the wrapped context unrecorded.
//!
//! A case may name a crash point: the k-th read, write, resize or sync, the requests that the
//! code awaits as it issues them. That request is recorded without a reply and never reaches
//! the runtime. The log takes no more lines, and [Death] resolves, so the case can end its run
//! there, which crashes the storage. A case may instead name a failure: the k-th read, write or
//! sync replies an injected I/O error and never reaches the runtime.
//!
//! A crash keeps what a sync covered. A [CrashPoint] may keep more, as the `Blob` docs allow a
//! crash to: every write and resize that completed, and for a resize at the crash point a length
//! on its way to the target. The storage is synced to that state before the process dies. A crash
//! point of the crash search (`src/search`) names the whole disk the crash leaves instead: the
//! bytes of every blob, which the search computed from what the docs allow.

use super::PANICKED;
use crate::{hex, kind};
use commonware_runtime::{
    Blob as _, BlobVersion, Clock, Error, Handle, IoBufMut, IoBufs, IoBufsMut, Metrics, Name,
    ReadOptions, Storage, Supervisor, WriteOptions,
    deterministic::{Blob, Context},
    telemetry::metrics::{Metric, Registered},
};
use governor::clock::{Clock as GovernorClock, ReasonablyRealtime};
use std::{
    future::Future,
    pin::Pin,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context as TaskContext, Poll, Waker},
};

/// One recorded line: a request and its reply, or a marker the harness adds.
struct Entry {
    line: String,
    reply: Option<String>,
}

/// The bytes of every blob a crash leaves, by partition and name. None removes the blob.
pub(crate) type Target = Vec<((String, Vec<u8>), Option<Vec<u8>>)>;

/// Where a run dies, and what the storage keeps when it does.
#[derive(Clone)]
pub(crate) struct CrashPoint {
    /// The number of the awaited request, from 1, before which the process dies.
    pub(crate) at: usize,
    /// Whether every write and resize that completed survives: each live blob is synced before
    /// the process dies. Otherwise only what a sync covered survives.
    pub(crate) keep: bool,
    /// For a crash at a resize: the length it reached on its way to the target, which
    /// survives. Otherwise the request takes no effect.
    pub(crate) reach: Option<u64>,
    /// The disk the crash leaves, written over the storage before the process dies.
    pub(crate) target: Option<Arc<Target>>,
}

impl CrashPoint {
    /// A death before the `at`-th awaited request that keeps only what a sync covered.
    pub(crate) const fn plain(at: usize) -> Self {
        Self {
            at,
            keep: false,
            reach: None,
            target: None,
        }
    }
}

/// The crash point of the current run.
#[derive(Default)]
struct Crash {
    /// The number of the awaited request, from 1, before which the process dies. 0 for none.
    at: AtomicUsize,
    /// Whether the crash keeps every write and resize that completed (`CrashPoint::keep`).
    keep: AtomicBool,
    /// The length a resize at the crash point reached (`CrashPoint::reach`).
    reach: Mutex<Option<u64>>,
    /// The disk the crash leaves (`CrashPoint::target`).
    target: Mutex<Option<Arc<Target>>>,
    /// The awaited requests issued so far.
    seen: AtomicUsize,
    /// Set when the process died.
    died: AtomicBool,
    /// The number of the read, write or sync, from 1, that fails. 0 for none.
    fail_at: AtomicUsize,
    /// The reads, writes and syncs issued so far.
    fail_seen: AtomicUsize,
    /// The task waiting for the death.
    waker: Mutex<Option<Waker>>,
}

/// The log shared by a context, its children and every blob opened through them.
#[derive(Clone, Default)]
pub(crate) struct Log {
    entries: Arc<Mutex<Vec<Entry>>>,
    blobs: Arc<Mutex<Vec<(String, Vec<u8>, Weak<Blob>)>>>,
    crash: Arc<Crash>,
    /// A crash point and a failure to arm at the start of a step of the run (`Log::arm_at`).
    armed: Arc<Mutex<Option<(usize, Option<CrashPoint>, usize)>>>,
}

/// Resolves when the process of a case dies at its crash point.
pub(crate) struct Death(Log);

impl Future for Death {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<()> {
        let crash = &self.0.crash;
        *crash.waker.lock().unwrap() = Some(cx.waker().clone());
        if crash.died.load(Ordering::SeqCst) {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

impl Log {
    /// Append a line and return its index. After a panic of the code under test, or after the
    /// process died, the line is dropped and the index is past the end.
    pub(crate) fn push(&self, line: String) -> usize {
        let mut e = self.entries.lock().unwrap();
        if PANICKED.load(Ordering::SeqCst) || self.crash.died.load(Ordering::SeqCst) {
            return usize::MAX;
        }
        e.push(Entry { line, reply: None });
        e.len() - 1
    }

    /// Let the process die at `point`, counting awaited requests from now on, or never.
    pub(crate) fn crash_at(&self, point: Option<CrashPoint>) {
        let p = point.unwrap_or(CrashPoint::plain(0));
        self.crash.at.store(p.at, Ordering::SeqCst);
        self.crash.keep.store(p.keep, Ordering::SeqCst);
        *self.crash.reach.lock().unwrap() = p.reach;
        *self.crash.target.lock().unwrap() = p.target;
        self.crash.seen.store(0, Ordering::SeqCst);
        self.crash.died.store(false, Ordering::SeqCst);
    }

    /// Count the crash point and the failure from the start of step `i` of the run, the first
    /// step being 0, instead of from now.
    pub(crate) fn arm_at(&self, i: usize, point: Option<CrashPoint>, fail: usize) {
        *self.armed.lock().unwrap() = Some((i, point, fail));
        self.crash_at(None);
        self.fail_at(0);
    }

    /// Step `i` of the run begins: arm what `arm_at` named for it.
    pub(crate) fn step(&self, i: usize) {
        let armed = self.armed.lock().unwrap().take_if(|(s, _, _)| *s == i);
        if let Some((_, point, fail)) = armed {
            self.crash_at(point);
            self.fail_at(fail);
        }
    }

    /// Forget a crash point that `arm_at` named and no step reached.
    pub(crate) fn disarm(&self) {
        *self.armed.lock().unwrap() = None;
    }

    /// Let the `k`-th read, write or sync from now on fail, `0` for none.
    pub(crate) fn fail_at(&self, k: usize) {
        self.crash.fail_at.store(k, Ordering::SeqCst);
        self.crash.fail_seen.store(0, Ordering::SeqCst);
    }

    /// Count one read, write or sync. True when it fails: its reply is recorded.
    fn fails_here(&self, i: usize) -> bool {
        let n = self.crash.fail_seen.fetch_add(1, Ordering::SeqCst) + 1;
        if n != self.crash.fail_at.load(Ordering::SeqCst) {
            return false;
        }
        self.reply(i, "err injected".into());
        true
    }

    /// Count one awaited request. True when the process dies before it.
    fn at_crash_point(&self) -> bool {
        let n = self.crash.seen.fetch_add(1, Ordering::SeqCst) + 1;
        n == self.crash.at.load(Ordering::SeqCst)
    }

    /// End the process: the log takes no more lines and [Death] resolves.
    fn die(&self) {
        self.crash.died.store(true, Ordering::SeqCst);
        if let Some(w) = self.crash.waker.lock().unwrap().take() {
            w.wake();
        }
    }

    /// Whether the process died at the crash point.
    pub(crate) fn died(&self) -> bool {
        self.crash.died.load(Ordering::SeqCst)
    }

    /// The death of the process, as a future.
    pub(crate) fn death(&self) -> Death {
        Death(self.clone())
    }

    /// Record the reply of the entry at `i`, if it was recorded.
    fn reply(&self, i: usize, reply: String) {
        if let Some(e) = self.entries.lock().unwrap().get_mut(i) {
            e.reply = Some(reply);
        }
    }

    /// The lines recorded so far, each request with its reply after `=`.
    pub(crate) fn lines(&self) -> Vec<String> {
        self.entries
            .lock()
            .unwrap()
            .iter()
            .map(|e| match &e.reply {
                Some(r) => format!("{} = {r}", e.line),
                None => e.line.clone(),
            })
            .collect()
    }

    /// The handles some owner still holds, by blob name.
    pub(crate) fn live(&self) -> Vec<(Vec<u8>, Arc<Blob>)> {
        let mut out: Vec<_> = self
            .blobs
            .lock()
            .unwrap()
            .iter()
            .filter_map(|(_, n, w)| w.upgrade().map(|b| (n.clone(), b)))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// The disk the crash of the run leaves, when its crash point names one.
    pub(crate) fn target(&self) -> Option<Arc<Target>> {
        self.crash.target.lock().unwrap().clone()
    }
}

/// The deterministic context with every storage request recorded in `log`.
pub(crate) struct Rec {
    pub(crate) inner: Context,
    pub(crate) log: Log,
}

/// A blob handle opened through [Rec].
pub(crate) struct RecBlob {
    inner: Arc<Blob>,
    name: Vec<u8>,
    log: Log,
}

/// The error of an injected failure.
fn injected() -> Error {
    Error::Io(Arc::new(std::io::Error::other("injected")))
}

/// The reply tokens of a result that returns nothing.
fn unit(r: &Result<(), Error>) -> String {
    match r {
        Ok(()) => "ok".into(),
        Err(e) => format!("err {}", kind(e)),
    }
}

impl Supervisor for Rec {
    fn name(&self) -> Name {
        self.inner.name()
    }

    fn child(&self, label: &'static str) -> Self {
        Self {
            inner: self.inner.child(label),
            log: self.log.clone(),
        }
    }

    fn with_attribute(self, key: &'static str, value: impl std::fmt::Display) -> Self {
        Self {
            inner: self.inner.with_attribute(key, value),
            log: self.log,
        }
    }
}

impl Clock for Rec {
    fn current(&self) -> std::time::SystemTime {
        self.inner.current()
    }

    fn sleep(
        &self,
        duration: std::time::Duration,
    ) -> impl std::future::Future<Output = ()> + Send + 'static + use<> {
        self.inner.sleep(duration)
    }

    fn sleep_until(
        &self,
        deadline: std::time::SystemTime,
    ) -> impl std::future::Future<Output = ()> + Send + 'static + use<> {
        self.inner.sleep_until(deadline)
    }
}

impl GovernorClock for Rec {
    type Instant = std::time::SystemTime;

    fn now(&self) -> Self::Instant {
        self.current()
    }
}

impl ReasonablyRealtime for Rec {}

impl Metrics for Rec {
    fn register<N: Into<String>, H: Into<String>, M: Metric>(
        &self,
        name: N,
        help: H,
        metric: M,
    ) -> Registered<M> {
        self.inner.register(name, help, metric)
    }

    fn encode(&self) -> String {
        self.inner.encode()
    }
}

impl Storage for Rec {
    type Blob = RecBlob;

    async fn open_versioned(
        &self,
        partition: &str,
        name: &[u8],
        versions: std::ops::RangeInclusive<BlobVersion>,
    ) -> Result<(RecBlob, u64, BlobVersion), Error> {
        let i = self.log.push(format!(
            "open {partition} {} {} {}",
            hex(name),
            versions.start(),
            versions.end()
        ));
        match self.inner.open_versioned(partition, name, versions).await {
            Ok((blob, len, version)) => {
                self.log.reply(i, format!("ok {len}"));
                let inner = Arc::new(blob);
                self.log.blobs.lock().unwrap().push((
                    partition.to_string(),
                    name.to_vec(),
                    Arc::downgrade(&inner),
                ));
                let blob = RecBlob {
                    inner,
                    name: name.to_vec(),
                    log: self.log.clone(),
                };
                Ok((blob, len, version))
            }
            Err(e) => {
                self.log.reply(i, format!("err {}", kind(&e)));
                Err(e)
            }
        }
    }

    async fn remove(&self, partition: &str, name: Option<&[u8]>) -> Result<(), Error> {
        let i = self.log.push(format!(
            "remove {partition} {}",
            name.map_or("*".into(), hex)
        ));
        let r = self.inner.remove(partition, name).await;
        self.log.reply(i, unit(&r));
        r
    }

    async fn scan(&self, partition: &str) -> Result<Vec<Vec<u8>>, Error> {
        let i = self.log.push(format!("scan {partition}"));
        let r = self.inner.scan(partition).await;
        let reply = match &r {
            Ok(names) => names
                .iter()
                .fold("ok".to_string(), |s, n| s + " " + &hex(n)),
            Err(e) => format!("err {}", kind(e)),
        };
        self.log.reply(i, reply);
        r
    }
}

impl RecBlob {
    /// Count one awaited request, a resize when `resize` is set. True when the process dies
    /// before it: the storage then keeps what the crash point keeps, and the process dies.
    async fn dies(&self, resize: bool) -> bool {
        if !self.log.at_crash_point() {
            return false;
        }
        let reach = *self.log.crash.reach.lock().unwrap();
        if let (true, Some(len)) = (resize, reach) {
            self.inner
                .resize(len)
                .await
                .expect("resize at the crash point");
            self.inner.sync().await.expect("sync at the crash point");
        }
        if self.log.crash.keep.load(Ordering::SeqCst) {
            for (_, blob) in self.log.live() {
                blob.sync().await.expect("sync at the crash point");
            }
        }
        self.log.die();
        true
    }
}

impl commonware_runtime::Blob for RecBlob {
    async fn read_at_buf(
        &self,
        offset: u64,
        len: usize,
        bufs: impl Into<IoBufsMut> + Send,
        options: ReadOptions,
    ) -> Result<IoBufsMut, Error> {
        // The Lean model has no request for a read into given buffers, so a use shows up as a
        // line the model never writes.
        self.log
            .push(format!("readbuf {} {offset} {len}", hex(&self.name)));
        self.inner.read_at_buf(offset, len, bufs, options).await
    }

    async fn read_at(
        &self,
        offset: u64,
        len: usize,
        options: ReadOptions,
    ) -> Result<IoBufsMut, Error> {
        let i = self
            .log
            .push(format!("read {} {offset} {len}", hex(&self.name)));
        if self.dies(false).await {
            return std::future::pending().await;
        }
        if self.log.fails_here(i) {
            return Err(injected());
        }
        match self.inner.read_at(offset, len, options).await {
            Ok(bufs) => {
                // The bytes are recorded from one coalesced buffer, which goes back to the
                // caller in place of the chunks the backend returned.
                let buf: IoBufMut = bufs.coalesce();
                self.log.reply(i, format!("ok {}", hex(buf.as_ref())));
                Ok(IoBufsMut::from(buf))
            }
            Err(e) => {
                self.log.reply(i, format!("err {}", kind(&e)));
                Err(e)
            }
        }
    }

    async fn write_at(
        &self,
        offset: u64,
        bufs: impl Into<IoBufs> + Send,
        options: WriteOptions,
    ) -> Result<(), Error> {
        let bufs: IoBufs = bufs.into();
        let mut bytes = Vec::with_capacity(bufs.len());
        bufs.for_each_chunk(|c| bytes.extend_from_slice(c));
        let sync = u8::from(options.contains(WriteOptions::SYNC));
        let i = self.log.push(format!(
            "write {} {offset} {} {sync}",
            hex(&self.name),
            hex(&bytes)
        ));
        if self.dies(false).await {
            return std::future::pending().await;
        }
        if self.log.fails_here(i) {
            return Err(injected());
        }
        let r = self.inner.write_at(offset, bufs, options).await;
        self.log.reply(i, unit(&r));
        r
    }

    async fn resize(&self, len: u64) -> Result<(), Error> {
        let i = self.log.push(format!("resize {} {len}", hex(&self.name)));
        if self.dies(true).await {
            return std::future::pending().await;
        }
        let r = self.inner.resize(len).await;
        self.log.reply(i, unit(&r));
        r
    }

    async fn sync(&self) -> Result<(), Error> {
        let i = self.log.push(format!("sync {}", hex(&self.name)));
        if self.dies(false).await {
            return std::future::pending().await;
        }
        if self.log.fails_here(i) {
            return Err(injected());
        }
        let r = self.inner.sync().await;
        // A sync shows its reply only when it fails: the reply of a started sync is not seen.
        if r.is_err() {
            self.log.reply(i, unit(&r));
        }
        r
    }

    async fn start_sync(&self) -> Handle<()> {
        // A started sync is the model's sync request, which completes after the call returns, so
        // no reply is recorded for it. The await of its handle records the result.
        self.log.push(format!("sync {}", hex(&self.name)));
        self.inner.start_sync().await
    }
}

impl Drop for RecBlob {
    fn drop(&mut self) {
        let i = self.log.push(format!("close {}", hex(&self.name)));
        self.log.reply(i, "ok".into());
    }
}
