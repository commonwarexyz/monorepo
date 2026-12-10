//! A storage context for the crash search.
//!
//! [Probe] forwards every request to the deterministic runtime and keeps a shadow of each blob:
//! its durable bytes, the mutations that completed since a sync covered them, and the mutations
//! in flight. A life (one process) may end before its k-th awaited request: that request is
//! never issued, the shadow is copied as it stands ([Snap]), and [Death] resolves. The crash
//! states of a snapshot (`cuts.rs`) are those the docs of `Blob` and `Storage` allow.
//!
//! ```text
//!  request          shadow
//!  open  -> Ok      the bytes readable now are durable (Storage, Durability): durable = visible
//!  write -> Ok      logged, unsynced (or pinned with the SYNC option), visible updated
//!  resize -> Ok     logged, unsynced, visible updated
//!  sync  -> Ok      every logged mutation that completed before the call becomes durable
//!  remove -> Ok     the name is gone (Storage::remove: "durably removed")
//!  death            the request is in flight, the shadow is copied
//! ```
//!
//! Each write or resize the code issues, the one in flight at a death included, also leaves the
//! bytes the code meant the blob to hold once it lands: the visible bytes, the mutations still
//! pending, then this one, with the end of what it wrote ([Life::intents]). A checksum the code
//! computed covers such bytes, so a unit that passes its checksum on a crash disk with bytes no
//! intent holds passed it by coincidence (`Explorer::coincidence` in `mod.rs`).

use super::Disk;
use commonware_runtime::{
    Blob as _, BlobVersion, Clock, Error, Handle, IoBufMut, IoBufs, IoBufsMut, Metrics, Name,
    ReadOptions, Storage, Supervisor, WriteOptions,
    deterministic::{Blob, Context},
    telemetry::metrics::{Metric, Registered},
};
use governor::clock::{Clock as GovernorClock, ReasonablyRealtime};
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context as TaskContext, Poll, Waker},
};

/// A blob by partition and name.
pub(crate) type Key = (String, Vec<u8>);

/// A mutation of a blob.
#[derive(Clone, Debug)]
pub(crate) enum Mut {
    /// A write at an offset. A write with the SYNC option that completed lands at every crash.
    Write {
        off: u64,
        bytes: Vec<u8>,
        sync: bool,
    },
    /// A resize to a length.
    Resize(u64),
}

/// Apply one mutation to the bytes of a blob. An empty write changes nothing (Blob::write_at).
pub(crate) fn apply(c: &mut Vec<u8>, m: &Mut) {
    match m {
        Mut::Write { off, bytes, .. } => {
            if bytes.is_empty() {
                return;
            }
            let off = *off as usize;
            if c.len() < off + bytes.len() {
                c.resize(off + bytes.len(), 0);
            }
            c[off..off + bytes.len()].copy_from_slice(bytes);
        }
        Mut::Resize(len) => c.resize(*len as usize, 0),
    }
}

/// One blob of the shadow.
#[derive(Clone, Debug)]
pub(crate) struct File {
    /// The bytes every crash keeps, apart from the logged mutations.
    pub(crate) durable: Vec<u8>,
    /// What a read observes.
    pub(crate) visible: Vec<u8>,
    /// Completed mutations no sync covered yet, oldest first, each with its completion number.
    pub(crate) log: Vec<(u64, Mut)>,
    /// Mutations issued and not completed, by issue number.
    pub(crate) pending: Vec<(u64, Mut)>,
}

/// The request at which a life ended.
#[derive(Clone, Debug)]
pub(crate) enum InFlight {
    /// A request that leaves nothing when interrupted: a read, a sync, a scan.
    Nothing,
    /// A write on a file of the shadow.
    Write {
        file: usize,
        off: u64,
        bytes: Vec<u8>,
    },
    /// A resize on a file of the shadow.
    Resize { file: usize, len: u64 },
    /// An open of a blob.
    Open(Key),
    /// A remove of a blob, or of a partition.
    Remove(String, Option<Vec<u8>>),
}

/// The blobs of a life.
#[derive(Clone, Debug, Default)]
pub(crate) struct Shadow {
    pub(crate) files: Vec<File>,
    /// The file each linked name holds.
    pub(crate) names: BTreeMap<Key, usize>,
    /// The partitions that exist.
    pub(crate) parts: BTreeSet<String>,
    /// Issue and completion numbers.
    issued: u64,
    completed: u64,
}

impl Shadow {
    /// The shadow of a disk at the start of a life: every byte is durable.
    fn of(disk: &Disk) -> Self {
        let mut s = Self {
            parts: disk.parts.clone(),
            ..Self::default()
        };
        for (key, bytes) in &disk.blobs {
            s.names.insert(key.clone(), s.files.len());
            s.files.push(File {
                durable: bytes.clone(),
                visible: bytes.clone(),
                log: Vec::new(),
                pending: Vec::new(),
            });
        }
        s
    }
}

/// The shadow when a life ended, and the request in flight then.
#[derive(Clone, Debug)]
pub(crate) struct Snap {
    pub(crate) shadow: Shadow,
    pub(crate) inflight: InFlight,
}

/// One storage request as the life issued it, for finding a request by kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Req {
    Open(Key),
    Remove(String, Option<Vec<u8>>),
    Scan(String),
    Read(Key),
    Write(Key, u64, usize),
    Resize(Key, u64),
    Sync(Key),
    StartSync(Key),
    ReadBuf(Key),
}

impl Req {
    /// Whether the recorder of the differential suite counts the request for its crash points:
    /// the reads, writes, resizes and syncs that the code awaits (`storefn/record.rs`).
    pub(crate) fn recorded(&self) -> bool {
        matches!(
            self,
            Self::Read(_) | Self::Write(..) | Self::Resize(..) | Self::Sync(_)
        )
    }

    /// Whether the request changes the bytes a crash may leave. An open is not counted: the
    /// one choice it adds, a new empty blob or none, is in the menu of the session's crashes.
    pub(crate) fn mutates(&self) -> bool {
        matches!(self, Self::Write(..) | Self::Resize(..) | Self::Remove(..))
    }

    /// Whether the request writes, resizes or syncs the blob `key`.
    pub(crate) fn commits_to(&self, key: &Key) -> bool {
        match self {
            Self::Write(k, ..) | Self::Resize(k, _) | Self::Sync(k) | Self::StartSync(k) => {
                k == key
            }
            _ => false,
        }
    }
}

/// The state of one life.
struct State {
    /// The awaited request, from 1, before which the process dies. 0 for none.
    crash_at: usize,
    seen: usize,
    died: bool,
    shadow: Shadow,
    snap: Option<Snap>,
    reqs: Vec<Req>,
    waker: Option<Waker>,
    /// A shadow inconsistency: an open whose bytes differ from the shadow's.
    odd: Option<String>,
    /// What each issued mutation meant its blob to hold, in issue order.
    intents: Vec<Intent>,
}

/// What one issued mutation meant its blob to hold: the blob, its bytes once the mutation lands,
/// and the end of the range it wrote (the new length, for a resize).
pub(crate) type Intent = (Key, Vec<u8>, usize);

impl State {
    /// Record what mutation `m` of file `f` means the blob to hold: its visible bytes, the
    /// mutations pending on it, then `m`.
    fn intend(&mut self, f: usize, m: &Mut) {
        let Some(key) = self
            .shadow
            .names
            .iter()
            .find(|(_, x)| **x == f)
            .map(|(k, _)| k.clone())
        else {
            return;
        };
        let file = &self.shadow.files[f];
        let mut bytes = file.visible.clone();
        for (_, p) in &file.pending {
            apply(&mut bytes, p);
        }
        apply(&mut bytes, m);
        let end = match m {
            Mut::Write { off, bytes: w, .. } => *off as usize + w.len(),
            Mut::Resize(len) => *len as usize,
        };
        self.intents.push((key, bytes, end));
    }
}

/// The state of one life, shared by the context, its children and every blob opened.
#[derive(Clone)]
pub(crate) struct Life(Arc<Mutex<State>>);

impl Life {
    /// A life on `disk` that dies before its `crash_at`-th awaited request, or never.
    pub(crate) fn new(disk: &Disk, crash_at: Option<usize>) -> Self {
        Self(Arc::new(Mutex::new(State {
            crash_at: crash_at.unwrap_or(0),
            seen: 0,
            died: false,
            shadow: Shadow::of(disk),
            snap: None,
            reqs: Vec::new(),
            waker: None,
            odd: None,
            intents: Vec::new(),
        })))
    }

    /// Count one awaited request. True when the process is dead or dies before it: the caller
    /// must then never complete.
    fn dies(&self, req: Req, flight: impl FnOnce(&Shadow) -> InFlight) -> bool {
        let mut s = self.0.lock().unwrap();
        if s.died {
            return true;
        }
        s.seen += 1;
        s.reqs.push(req);
        if s.seen != s.crash_at {
            return false;
        }
        let inflight = flight(&s.shadow);
        match &inflight {
            InFlight::Write { file, off, bytes } => {
                let m = Mut::Write {
                    off: *off,
                    bytes: bytes.clone(),
                    sync: false,
                };
                s.intend(*file, &m);
            }
            InFlight::Resize { file, len } => s.intend(*file, &Mut::Resize(*len)),
            _ => {}
        }
        s.snap = Some(Snap {
            shadow: s.shadow.clone(),
            inflight,
        });
        s.died = true;
        if let Some(w) = s.waker.take() {
            w.wake();
        }
        true
    }

    fn file_of(&self, key: &Key) -> Option<usize> {
        self.0.lock().unwrap().shadow.names.get(key).copied()
    }

    fn opened(&self, key: Key, contents: Vec<u8>, len: u64) {
        let mut s = self.0.lock().unwrap();
        if s.died {
            return;
        }
        if contents.len() as u64 != len {
            s.odd = Some(format!(
                "open {key:?}: length {len}, read {}",
                contents.len()
            ));
        }
        s.shadow.parts.insert(key.0.clone());
        if let Some(&f) = s.shadow.names.get(&key) {
            if s.shadow.files[f].visible != contents {
                s.odd = Some(format!("open {key:?}: bytes differ from the shadow"));
            }
            let file = &mut s.shadow.files[f];
            file.durable = contents.clone();
            file.visible = contents;
            file.log.clear();
            file.pending.clear();
        } else {
            let f = s.shadow.files.len();
            s.shadow.names.insert(key, f);
            s.shadow.files.push(File {
                durable: contents.clone(),
                visible: contents,
                log: Vec::new(),
                pending: Vec::new(),
            });
        }
    }

    fn issue(&self, file: usize, m: Mut) -> u64 {
        let mut s = self.0.lock().unwrap();
        s.intend(file, &m);
        s.shadow.issued += 1;
        let n = s.shadow.issued;
        s.shadow.files[file].pending.push((n, m));
        n
    }

    fn complete(&self, file: usize, n: u64, ok: bool) {
        let mut s = self.0.lock().unwrap();
        if s.died {
            return;
        }
        s.shadow.completed += 1;
        let c = s.shadow.completed;
        let f = &mut s.shadow.files[file];
        let Some(i) = f.pending.iter().position(|(k, _)| *k == n) else {
            return;
        };
        let (_, m) = f.pending.remove(i);
        if ok {
            apply(&mut f.visible, &m);
            f.log.push((c, m));
        }
    }

    /// The completion number when a sync is called: the sync covers what completed by then.
    fn mark(&self) -> u64 {
        self.0.lock().unwrap().shadow.completed
    }

    fn fold(&self, file: usize, mark: u64) {
        let mut s = self.0.lock().unwrap();
        if s.died {
            return;
        }
        let f = &mut s.shadow.files[file];
        let n = f.log.iter().take_while(|(c, _)| *c <= mark).count();
        let covered: Vec<(u64, Mut)> = f.log.drain(..n).collect();
        for (_, m) in &covered {
            apply(&mut f.durable, m);
        }
    }

    fn removed(&self, partition: &str, name: Option<&[u8]>) {
        let mut s = self.0.lock().unwrap();
        if s.died {
            return;
        }
        match name {
            Some(n) => {
                s.shadow.names.remove(&(partition.to_string(), n.to_vec()));
            }
            None => {
                s.shadow.names.retain(|k, _| k.0 != partition);
                s.shadow.parts.remove(partition);
            }
        }
    }

    /// Whether the process died at its crash point.
    pub(crate) fn died(&self) -> bool {
        self.0.lock().unwrap().died
    }

    /// The awaited requests of the life, in order.
    pub(crate) fn requests(&self) -> Vec<Req> {
        self.0.lock().unwrap().reqs.clone()
    }

    /// The snapshot at the crash point, or the shadow at the end of the life.
    pub(crate) fn snap(&self) -> Snap {
        let s = self.0.lock().unwrap();
        s.snap.clone().unwrap_or_else(|| Snap {
            shadow: s.shadow.clone(),
            inflight: InFlight::Nothing,
        })
    }

    /// A shadow inconsistency, if one was seen.
    pub(crate) fn odd(&self) -> Option<String> {
        self.0.lock().unwrap().odd.clone()
    }

    /// What each mutation the life issued meant its blob to hold, in issue order.
    pub(crate) fn intents(&self) -> Vec<Intent> {
        self.0.lock().unwrap().intents.clone()
    }

    /// The death of the process, as a future.
    pub(crate) fn death(&self) -> Death {
        Death(self.clone())
    }
}

/// Resolves when the process dies at its crash point.
pub(crate) struct Death(Life);

impl Future for Death {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<()> {
        let mut s = (self.0).0.lock().unwrap();
        if s.died {
            return Poll::Ready(());
        }
        s.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

/// The deterministic context with every storage request shadowed in a [Life].
pub(crate) struct Probe {
    pub(crate) inner: Context,
    pub(crate) life: Life,
}

/// A blob opened through [Probe].
pub(crate) struct ProbeBlob {
    inner: Blob,
    key: Key,
    file: usize,
    life: Life,
}

impl Supervisor for Probe {
    fn name(&self) -> Name {
        self.inner.name()
    }

    fn child(&self, label: &'static str) -> Self {
        Self {
            inner: self.inner.child(label),
            life: self.life.clone(),
        }
    }

    fn with_attribute(self, key: &'static str, value: impl std::fmt::Display) -> Self {
        Self {
            inner: self.inner.with_attribute(key, value),
            life: self.life,
        }
    }
}

impl Clock for Probe {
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

impl GovernorClock for Probe {
    type Instant = std::time::SystemTime;

    fn now(&self) -> Self::Instant {
        self.current()
    }
}

impl ReasonablyRealtime for Probe {}

impl Metrics for Probe {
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

impl Storage for Probe {
    type Blob = ProbeBlob;

    async fn open_versioned(
        &self,
        partition: &str,
        name: &[u8],
        versions: std::ops::RangeInclusive<BlobVersion>,
    ) -> Result<(ProbeBlob, u64, BlobVersion), Error> {
        let key: Key = (partition.to_string(), name.to_vec());
        let flight = InFlight::Open(key.clone());
        if self.life.dies(Req::Open(key.clone()), |_| flight) {
            return std::future::pending().await;
        }
        let (blob, len, version) = self.inner.open_versioned(partition, name, versions).await?;
        // The bytes readable now become durable: read them past the shadow.
        let mut contents = Vec::new();
        if len > 0 {
            let buf: IoBufMut = blob
                .read_at(0, len as usize, ReadOptions::default())
                .await
                .expect("read of an opened blob")
                .coalesce();
            contents = buf.as_ref().to_vec();
        }
        self.life.opened(key.clone(), contents, len);
        let file = self.life.file_of(&key).expect("opened file");
        Ok((
            ProbeBlob {
                inner: blob,
                key,
                file,
                life: self.life.clone(),
            },
            len,
            version,
        ))
    }

    async fn remove(&self, partition: &str, name: Option<&[u8]>) -> Result<(), Error> {
        let req = Req::Remove(partition.to_string(), name.map(<[u8]>::to_vec));
        let flight = InFlight::Remove(partition.to_string(), name.map(<[u8]>::to_vec));
        if self.life.dies(req, |_| flight) {
            return std::future::pending().await;
        }
        let r = self.inner.remove(partition, name).await;
        if r.is_ok() {
            self.life.removed(partition, name);
        }
        r
    }

    async fn scan(&self, partition: &str) -> Result<Vec<Vec<u8>>, Error> {
        if self
            .life
            .dies(Req::Scan(partition.to_string()), |_| InFlight::Nothing)
        {
            return std::future::pending().await;
        }
        self.inner.scan(partition).await
    }
}

impl commonware_runtime::Blob for ProbeBlob {
    async fn read_at_buf(
        &self,
        offset: u64,
        len: usize,
        bufs: impl Into<IoBufsMut> + Send,
        options: ReadOptions,
    ) -> Result<IoBufsMut, Error> {
        if self
            .life
            .dies(Req::ReadBuf(self.key.clone()), |_| InFlight::Nothing)
        {
            return std::future::pending().await;
        }
        self.inner.read_at_buf(offset, len, bufs, options).await
    }

    async fn read_at(
        &self,
        offset: u64,
        len: usize,
        options: ReadOptions,
    ) -> Result<IoBufsMut, Error> {
        if self
            .life
            .dies(Req::Read(self.key.clone()), |_| InFlight::Nothing)
        {
            return std::future::pending().await;
        }
        self.inner.read_at(offset, len, options).await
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
        let sync = options.contains(WriteOptions::SYNC);
        let file = self.file;
        let req = Req::Write(self.key.clone(), offset, bytes.len());
        let flight = InFlight::Write {
            file,
            off: offset,
            bytes: bytes.clone(),
        };
        if self.life.dies(req, |_| flight) {
            return std::future::pending().await;
        }
        let n = self.life.issue(
            file,
            Mut::Write {
                off: offset,
                bytes,
                sync,
            },
        );
        let r = self.inner.write_at(offset, bufs, options).await;
        self.life.complete(file, n, r.is_ok());
        r
    }

    async fn resize(&self, len: u64) -> Result<(), Error> {
        let file = self.file;
        let flight = InFlight::Resize { file, len };
        if self
            .life
            .dies(Req::Resize(self.key.clone(), len), |_| flight)
        {
            return std::future::pending().await;
        }
        let n = self.life.issue(file, Mut::Resize(len));
        let r = self.inner.resize(len).await;
        self.life.complete(file, n, r.is_ok());
        r
    }

    async fn sync(&self) -> Result<(), Error> {
        if self
            .life
            .dies(Req::Sync(self.key.clone()), |_| InFlight::Nothing)
        {
            return std::future::pending().await;
        }
        let mark = self.life.mark();
        let r = self.inner.sync().await;
        if r.is_ok() {
            self.life.fold(self.file, mark);
        }
        r
    }

    async fn start_sync(&self) -> Handle<()> {
        if self
            .life
            .dies(Req::StartSync(self.key.clone()), |_| InFlight::Nothing)
        {
            return std::future::pending().await;
        }
        let mark = self.life.mark();
        let h = self.inner.start_sync().await;
        let life = self.life.clone();
        let file = self.file;
        Handle::from_future(async move {
            let r = h.await;
            if r.is_ok() {
                life.fold(file, mark);
            }
            r
        })
    }
}
