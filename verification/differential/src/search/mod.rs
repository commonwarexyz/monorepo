//! A crash-point search over scripts of public calls, checked against the documented promise of
//! each component on the production Rust alone.
//!
//! A script is a few sessions of public calls of one component (`metadata.rs`, `journal.rs`,
//! `paged.rs`). The search runs it on the deterministic runtime through [probe::Probe], which
//! shadows every blob, and lets the process die before every awaited request and at the end of
//! every session. Each death leaves every disk of the crash menu (`cuts.rs`): what the docs of
//! `Blob` and `Storage` allow a crash to keep, every tear shape of every unsynced write included.
//! On each such disk the component is opened again, and that open is itself cut at every
//! request. A tear also gets its complement: the next session runs from the torn disk and dies at
//! each write of the torn blob, landing exactly the bytes the first tear did not. A last open
//! checks the promise the component documents:
//!
//! ```text
//!  session 1 .. n          the script, each session from the disk the last one left
//!   death before req k      disks of the crash menu
//!     open, death at j      disks of the crash menu of the open               (depth 2)
//!     next session, death   the complement of the tear, at each write of the torn blob
//!       open: check         the promise of the component, or a finding
//! ```
//!
//! The promise of every component: after any crashes an open returns the state of the last
//! completed commit or of a commit in flight since, never an older commit that an open dropped and
//! never data that no commit wrote together. One exception is out of scope by the owner's rule: a
//! torn or cut unit whose bytes pass their own CRC-32C by coincidence. A checked open that breaks
//! the promise on a disk holding such a unit ([Explorer::coincidence]: a unit passes its checksum
//! and no mutation of the lives that made the disk meant its blob to hold those bytes) is a
//! discarded run, counted, never a finding.
//!
//! The adversary of `crc.rs` makes such coincidences on purpose. A free `u64` of a script (a key of
//! the metadata store, the target of `init_at_size`) is its to choose: it finds values that make a
//! torn or cut copy verify and runs the script again with each value on the real code. It runs
//! only when asked ([Opts::adversary]), and each class it shows is reported as "outside scope:
//! checksum coincidence".

mod crc;
mod cuts;
mod journal;
mod metadata;
mod paged;
mod pages;
mod probe;

use commonware_runtime::{Blob as _, Storage as _, WriteOptions, deterministic};
use commonware_utils::TestRng;
use cuts::{Shapes, Tear};
use futures::future::select;
use probe::{Intent, Key, Life, Probe, Req, Snap};
use rand::RngExt as _;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fmt::Debug,
    future::Future,
    hash::{DefaultHasher, Hash, Hasher},
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Instant,
};

/// The durable state between two lives: the bytes of every blob, and the partitions.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct Disk {
    pub(crate) blobs: BTreeMap<Key, Vec<u8>>,
    pub(crate) parts: BTreeSet<String>,
}

/// What one life did.
pub(crate) struct Lived {
    pub(crate) snap: Snap,
    pub(crate) died: bool,
    pub(crate) reqs: Vec<Req>,
    pub(crate) odd: Option<String>,
    pub(crate) panic: Option<String>,
    pub(crate) intents: Vec<Intent>,
}

/// Write a disk on a fresh runtime, every byte durable.
async fn write_disk(ctx: &deterministic::Context, disk: &Disk) {
    for ((p, n), bytes) in &disk.blobs {
        let (b, _) = ctx.open(p, n).await.expect("open in setup");
        if !bytes.is_empty() {
            b.write_at(0, bytes.clone(), WriteOptions::SYNC)
                .await
                .expect("write in setup");
        }
    }
    for p in &disk.parts {
        if !disk.blobs.keys().any(|k| &k.0 == p) {
            let (b, _) = ctx.open(p, b"_").await.expect("open in setup");
            drop(b);
            ctx.remove(p, Some(b"_")).await.expect("remove in setup");
        }
    }
}

/// The text of a panic payload.
fn panic_text(e: &Box<dyn std::any::Any + Send>) -> String {
    e.downcast_ref::<&str>()
        .map(|s| s.to_string())
        .or_else(|| e.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "panic".into())
}

/// One life on `disk`: `body` runs on a [Probe] until it returns or the process dies before its
/// `crash_at`-th awaited request.
pub(crate) fn live<F, Fut>(disk: &Disk, crash_at: Option<usize>, body: F) -> Lived
where
    F: FnOnce(Probe) -> Fut,
    Fut: Future<Output = ()>,
{
    let runner = deterministic::Runner::new(deterministic::Config::new().with_seed(0));
    let (_, cp) = runner.start_and_recover(|ctx| async move { write_disk(&ctx, disk).await });
    let life = Life::new(disk, crash_at);
    let mine = life.clone();
    let runner = deterministic::Runner::from(cp);
    let r = catch_unwind(AssertUnwindSafe(move || {
        runner.start_and_recover(move |ctx| async move {
            let death = mine.death();
            let probe = Probe {
                inner: ctx,
                life: mine,
            };
            select(Box::pin(body(probe)), death).await;
        })
    }));
    Lived {
        snap: life.snap(),
        died: life.died(),
        reqs: life.requests(),
        odd: life.odd(),
        panic: r.err().map(|e| panic_text(&e)),
        intents: life.intents(),
    }
}

/// The verdict of the last open of a chain.
#[derive(Clone, Debug)]
pub(crate) enum Verdict {
    /// The promise holds. The text says what the open returned.
    Holds,
    /// The promise is broken: a class and what the open returned against what was promised.
    Broken(&'static str, String),
}

/// The checksummed format of a blob: what a unit that passes its checksum is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Format {
    /// A copy in the format of `Metadata`: the whole blob, whose last four bytes are the CRC-32C
    /// of the bytes before them.
    Copy,
    /// Physical pages of the paged writer of this logical page size, each with its CRC record.
    Pages(u64),
    /// No checksum.
    Raw,
}

/// One component under the search.
pub(crate) trait Component {
    /// A script of public calls.
    type Script: Clone + Debug + Send + Sync;
    /// What a reopen must return: the promise after the calls so far.
    type Promise: Clone + Debug + Default + Eq + Hash + Send;
    /// The name of the component in reports.
    const NAME: &'static str;
    /// A random script.
    fn script(rng: &mut TestRng) -> Self::Script;
    /// The number of sessions of a script.
    fn sessions(s: &Self::Script) -> usize;
    /// Whether the script uses the free parameter.
    fn free(s: &Self::Script) -> bool;
    /// Session `i`: the open and the calls, with `p` as the free parameter. The promise is kept
    /// in `promise` as the calls return, so a death leaves the promise of its point.
    fn session(
        probe: Probe,
        s: &Self::Script,
        i: usize,
        p: u64,
        promise: Arc<Mutex<Self::Promise>>,
    ) -> impl Future<Output = ()>;
    /// The open of the next run, with no call after it.
    fn reopen(probe: Probe, s: &Self::Script) -> impl Future<Output = ()>;
    /// The open of the next run, checked against the promise.
    fn check(
        probe: Probe,
        s: &Self::Script,
        promise: &Self::Promise,
    ) -> impl Future<Output = Verdict>;
    /// Whether a blob is a copy in the format of `Metadata`, the adversary's target.
    fn copy(key: &Key) -> bool;
    /// The other copy of the same store.
    fn other(key: &Key) -> Key;
    /// The checksummed format of a blob of the script.
    fn format(s: &Self::Script, key: &Key) -> Format;
    /// Smaller scripts, for shrinking a finding.
    fn smaller(s: &Self::Script) -> Vec<Self::Script>;
    /// A script as text, with the free parameter.
    fn show(s: &Self::Script, p: u64) -> String;
    /// Session `i` as the differential suite runs it, or None when it has a call the suite has
    /// no step for.
    fn chain_session(s: &Self::Script, i: usize, p: u64) -> Option<crate::storefn::Session>;
    /// Whether session `i`, from the promise it starts with, completes a page of a paged blob or
    /// fills a blob: the Lean side reaches the page cache then, which is not generated.
    fn flushes_pages(s: &Self::Script, i: usize, start: &Self::Promise) -> bool;
}

/// Limits of the search.
#[derive(Clone, Debug)]
pub(crate) struct Opts {
    /// Crashes in a row before the checked open: 1 or 2.
    pub(crate) depth: usize,
    /// Whether the adversary of `crc.rs` runs. Its classes are outside scope: checksum
    /// coincidences.
    pub(crate) adversary: bool,
    /// Whether the menus hold the shaped tears and their complements (`cuts.rs`), or the classic
    /// menu only.
    pub(crate) shapes: bool,
}

/// One broken promise.
#[derive(Clone, Debug)]
pub(crate) struct Found {
    pub(crate) class: &'static str,
    /// The unit of the checked disk that passed its checksum by coincidence: the broken promise
    /// is then outside scope.
    pub(crate) coincidence: Option<String>,
    pub(crate) detail: String,
    pub(crate) chain: Vec<String>,
    pub(crate) p: u64,
    /// The chain as steps, when the adversary found it.
    pub(crate) steps: Option<Steps>,
}

impl Found {
    /// The class as reports name it.
    fn name(&self) -> String {
        match self.coincidence {
            Some(_) => format!("outside scope: checksum coincidence ({})", self.class),
            None => self.class.to_string(),
        }
    }
}

/// Counters of a search.
#[derive(Clone, Debug, Default)]
pub struct Stats {
    /// Lives run on the deterministic runtime.
    pub lives: u64,
    /// Distinct disks a checked open ran on.
    pub checks: u64,
    /// Copy prefixes the adversary tried, solved, and ran.
    pub candidates: u64,
    pub solved: u64,
    pub reruns: u64,
    /// Reruns whose disk differed from the prediction (the parameter changed the control flow).
    pub diverged: u64,
    /// Second crashes that landed the complement of a first tear.
    pub pairs: u64,
    /// Checked opens that broke the promise on a disk with a unit that passed its checksum by
    /// coincidence, with the adversary off: discarded runs.
    pub discarded: u64,
    /// The chain of the first discarded run and the unit that passed.
    pub first_discarded: Option<String>,
}

impl Stats {
    fn add(&mut self, o: &Stats) {
        self.lives += o.lives;
        self.checks += o.checks;
        self.candidates += o.candidates;
        self.solved += o.solved;
        self.reruns += o.reruns;
        self.diverged += o.diverged;
        self.pairs += o.pairs;
        self.discarded += o.discarded;
        if self.first_discarded.is_none() {
            self.first_discarded = o.first_discarded.clone();
        }
    }
}

/// The values of the free parameter for the two tainted runs: their eight bytes are distinct,
/// and each is a multiple of 4, as journal sizes in blobs of 1, 2 or 4 items need.
const PA: u64 = 0x1F2E_3D4C_5B6A_7980;
const PB: u64 = 0x0817_2635_4453_6274;

/// The most scripts the adversary runs again for one script.
const MAX_RERUNS: u64 = 2000;

/// The most crash disks of one script that a second session follows ([Explorer::follow]).
const FOLLOWS: usize = 4;

/// A copy in the format of `Metadata` that holds bytes failing validation.
fn torn_copy<C: Component>(d: &Disk) -> Option<Key> {
    d.blobs
        .iter()
        .find(|(k, b)| C::copy(k) && !b.is_empty() && !crc::verifies(b))
        .map(|(k, _)| k.clone())
}

/// The bits of p the adversary keeps from p_a, tried in order: the low byte and the top two
/// bytes, then the low byte only, then none.
const PINS: [u64; 3] = [0xFFFF_0000_0000_00FF, 0xFF, 0];

fn hash_of<T: Hash + ?Sized>(t: &T) -> u64 {
    let mut h = DefaultHasher::new();
    t.hash(&mut h);
    h.finish()
}

/// The whole physical pages of a blob of logical page size `ps`.
fn full_pages(bytes: &[u8], ps: u64) -> impl Iterator<Item = &[u8]> {
    bytes.chunks_exact((ps + pages::RECORD) as usize)
}

/// The units the lives of one chain meant to write, by hash: each metadata copy that passes its
/// checksum, as an issued write or resize meant the copy to hold it up to the end of what it
/// wrote, and each page slot that validates in the bytes an issued mutation meant a paged blob
/// to hold, with the bytes it covers. Every byte of a chain's disk comes from a write of one of
/// its lives, so a unit that passes its checksum and is not here passed it by coincidence.
#[derive(Clone, Debug, Default)]
struct Meant {
    copies: HashSet<u64>,
    slots: HashSet<u64>,
}

/// The search of one script.
struct Explorer<'a, C: Component> {
    script: &'a C::Script,
    opts: &'a Opts,
    seen: HashSet<(u64, u64, usize)>,
    /// The copy prefixes the adversary ran, with the other copy, the crash point and whether the
    /// prefix is the whole copy.
    tried: HashSet<u64>,
    /// The disk, the promise and the units meant at the start of each session, per parameter.
    starts: HashMap<u64, Vec<(Disk, C::Promise, Meant)>>,
    /// Crash disks that left a copy failing validation, with the session that crashed, the
    /// promise there, the chain and its units meant, for [Explorer::follow], each once per
    /// session and promise.
    follows: Vec<(usize, Disk, C::Promise, Vec<String>, Meant)>,
    followed: HashSet<u64>,
    /// The torn disks [Explorer::pair] ran, with the session, the promise and the tear.
    paired: HashSet<u64>,
    stats: Stats,
    found: Vec<Found>,
}

impl<'a, C: Component> Explorer<'a, C> {
    fn new(script: &'a C::Script, opts: &'a Opts) -> Self {
        Self {
            script,
            opts,
            seen: HashSet::new(),
            tried: HashSet::new(),
            starts: HashMap::new(),
            follows: Vec::new(),
            followed: HashSet::new(),
            paired: HashSet::new(),
            stats: Stats::default(),
            found: Vec::new(),
        }
    }

    fn live<F, Fut>(&mut self, disk: &Disk, crash_at: Option<usize>, body: F) -> Lived
    where
        F: FnOnce(Probe) -> Fut,
        Fut: Future<Output = ()>,
    {
        self.stats.lives += 1;
        let l = live(disk, crash_at, body);
        if let Some(odd) = &l.odd {
            self.record("harness", format!("shadow: {odd}"), Vec::new(), 0, None);
        }
        l
    }

    /// The units of `base` and those the mutations of life `l` meant to write.
    fn meant(&self, base: &Meant, l: &Lived) -> Meant {
        let mut m = base.clone();
        self.learn(&mut m, &l.intents);
        m
    }

    /// Add the units the mutations of a life meant to write ([Meant]).
    fn learn(&self, meant: &mut Meant, intents: &[Intent]) {
        for (key, bytes, end) in intents {
            match C::format(self.script, key) {
                Format::Copy => {
                    let unit = &bytes[..(*end).min(bytes.len())];
                    if crc::verifies(unit) {
                        meant.copies.insert(hash_of(unit));
                    }
                }
                Format::Pages(ps) => {
                    for page in full_pages(bytes, ps) {
                        for (slot, len, crc) in pages::valid_slots(page) {
                            let covered = &page[..usize::from(len)];
                            meant.slots.insert(hash_of(&(slot, len, crc, covered)));
                        }
                    }
                }
                Format::Raw => {}
            }
        }
    }

    /// A unit of `d` that passes its checksum although no mutation of the chain that made `d`
    /// meant its blob to hold those bytes: a metadata copy, or the slot a reader takes of a
    /// physical page.
    fn coincidence(&self, d: &Disk, meant: &Meant) -> Option<String> {
        for (key, bytes) in &d.blobs {
            let blob = format!("{} {}", key.0, cuts::show_name(&key.1));
            match C::format(self.script, key) {
                Format::Copy => {
                    if crc::verifies(bytes) && !meant.copies.contains(&hash_of(&bytes[..])) {
                        return Some(format!(
                            "{blob}: its {} bytes pass the copy's checksum, and no write of the \
                             chain meant them",
                            bytes.len()
                        ));
                    }
                }
                Format::Pages(ps) => {
                    for (q, page) in full_pages(bytes, ps).enumerate() {
                        let Some((slot, len, crc)) = pages::validated(page) else {
                            continue;
                        };
                        let covered = &page[..usize::from(len)];
                        if !meant.slots.contains(&hash_of(&(slot, len, crc, covered))) {
                            return Some(format!(
                                "{blob}: page {q} passes the checksum of its slot {slot} over \
                                 {len} bytes, and no write of the chain meant them"
                            ));
                        }
                    }
                }
                Format::Raw => {}
            }
        }
        None
    }

    fn record(
        &mut self,
        class: &'static str,
        detail: String,
        chain: Vec<String>,
        p: u64,
        coincidence: Option<String>,
    ) {
        let class = mechanism(class, &chain);
        if (self.found.iter())
            .any(|f| f.class == class && f.coincidence.is_some() == coincidence.is_some())
        {
            return;
        }
        self.found.push(Found {
            class,
            coincidence,
            detail,
            chain,
            p,
            steps: None,
        });
    }

    /// A broken promise on `d`, made by a chain whose units are `meant`. When a unit of `d`
    /// passed its checksum by coincidence it is outside scope: a discarded run, counted, or with
    /// the adversary on a class outside scope. Returns whether the chain goes on from `d`.
    fn broken(
        &mut self,
        d: &Disk,
        meant: &Meant,
        class: &'static str,
        detail: String,
        chain: Vec<String>,
        p: u64,
    ) -> bool {
        match self.coincidence(d, meant) {
            Some(why) if !self.opts.adversary => {
                self.stats.discarded += 1;
                if self.stats.first_discarded.is_none() {
                    self.stats.first_discarded = Some(format!("{}; {why}", chain.join("; ")));
                }
                false
            }
            why => {
                self.record(class, detail, chain, p, why);
                true
            }
        }
    }

    /// Session `i` with parameter `p` from its start, dying before request `k` or never, with the
    /// units its chain meant.
    fn session(&mut self, i: usize, p: u64, k: Option<usize>) -> (Lived, C::Promise, Meant) {
        let (disk, promise, meant) = self.start(i, p);
        let (l, promise) = self.session_on(i, p, &disk, promise, k);
        let meant = self.meant(&meant, &l);
        (l, promise, meant)
    }

    /// Session `i` with parameter `p` from `disk` and the promise there, dying before request
    /// `k` or never.
    fn session_on(
        &mut self,
        i: usize,
        p: u64,
        disk: &Disk,
        promise: C::Promise,
        k: Option<usize>,
    ) -> (Lived, C::Promise) {
        let shared = Arc::new(Mutex::new(promise));
        let s = self.script;
        let sh = shared.clone();
        let l = self.live(disk, k, move |probe| C::session(probe, s, i, p, sh));
        let promise = shared.lock().unwrap().clone();
        (l, promise)
    }

    /// The disk, promise and units meant at the start of session `i`: the sessions before it ran
    /// to their end, and each end kept every completed mutation.
    fn start(&mut self, i: usize, p: u64) -> (Disk, C::Promise, Meant) {
        if !self.starts.contains_key(&p) {
            let mut v = vec![(Disk::default(), C::Promise::default(), Meant::default())];
            for j in 0..C::sessions(self.script) {
                let (disk, promise, meant) = v[j].clone();
                let shared = Arc::new(Mutex::new(promise));
                let s = self.script;
                let sh = shared.clone();
                let l = self.live(&disk, None, move |probe| C::session(probe, s, j, p, sh));
                let end = cuts::crash_disks(&l.snap, 0).swap_remove(0).1;
                let promise = shared.lock().unwrap().clone();
                let meant = self.meant(&meant, &l);
                v.push((end, promise, meant));
            }
            self.starts.insert(p, v);
        }
        self.starts[&p][i].clone()
    }

    /// The menu of a crash at `snap` that the options select.
    fn menu(&self, snap: &Snap, seed: u64) -> Vec<cuts::Crash> {
        let shapes = if self.opts.shapes {
            Shapes::Shaped
        } else {
            Shapes::Classic
        };
        cuts::crash_menu(snap, seed, shapes)
    }

    /// Every crash point of every session, with the free parameter at p_a.
    fn explore(&mut self) {
        for i in 0..C::sessions(self.script) {
            let (base, end_promise, end_meant) = self.session(i, PA, None);
            if let Some(e) = &base.panic {
                self.record("panic", e.clone(), vec![format!("session {i}")], PA, None);
                return;
            }
            let n = base.reqs.len();
            for k in 1..=n + 1 {
                let (snap, promise, meant) = if k <= n {
                    let (l, pr, m) = self.session(i, PA, Some(k));
                    if !l.died {
                        continue;
                    }
                    (l.snap, pr, m)
                } else {
                    (base.snap.clone(), end_promise.clone(), end_meant.clone())
                };
                let at = if k <= n {
                    format!(
                        "session {i} dies before request {k} ({:?})",
                        base.reqs[k - 1]
                    )
                } else {
                    format!("session {i} ends")
                };
                for c in self.menu(&snap, seed_of(i, k)) {
                    let chain = vec![format!("{at}, crash: {}", c.label)];
                    if self.opts.depth >= 2
                        && torn_copy::<C>(&c.disk).is_some()
                        && self.followed.insert(hash_of(&(i, &c.disk, &promise)))
                    {
                        let f = (
                            i,
                            c.disk.clone(),
                            promise.clone(),
                            chain.clone(),
                            meant.clone(),
                        );
                        self.follows.push(f);
                    }
                    let two = self.opts.depth >= 2 && self.opts.shapes;
                    if let (true, Some(t)) = (two, &c.tear) {
                        self.pair(i, &c.disk, &promise, &chain, t, &meant);
                    }
                    self.recover(c.disk, &promise, 1, chain, PA, c.tear.as_ref(), &meant);
                }
            }
        }
        if self.opts.depth >= 2 {
            self.follow_some();
        }
    }

    /// A sample of the crash disks that left a copy failing validation, each followed by the
    /// next session ([Explorer::follow]). The sample is a function of the script.
    fn follow_some(&mut self) {
        let mut rng = TestRng::new(hash_of(&format!("{:?}", self.script)));
        let mut picks = std::mem::take(&mut self.follows);
        for _ in 0..FOLLOWS.min(picks.len()) {
            let (i, d, promise, chain, meant) = picks.swap_remove(rng.random_range(0..picks.len()));
            self.follow(i, d, promise, chain, &meant);
        }
    }

    /// The second crash after a crash that left a copy failing validation: the next session (the
    /// same one again after the last) runs from that disk to its end, and dies before each of its
    /// requests that changes or syncs that copy, with every disk of the copy's menu. An open
    /// keeps such a copy as it is, and the first commit after it rewrites the copy whole.
    fn follow(
        &mut self,
        i: usize,
        d: Disk,
        promise: C::Promise,
        chain: Vec<String>,
        meant: &Meant,
    ) {
        let Some(key) = torn_copy::<C>(&d) else {
            return;
        };
        let j = if i + 1 < C::sessions(self.script) {
            i + 1
        } else {
            i
        };
        let (base, end) = self.session_on(j, PA, &d, promise.clone(), None);
        if let Some(e) = &base.panic {
            let mut c = chain;
            c.push(format!("session {j} runs from that disk"));
            self.broken(&d, meant, "panic", e.clone(), c, PA);
            return;
        }
        let end_disk = cuts::crash_disks(&base.snap, 0).swap_remove(0).1;
        let mut c = chain.clone();
        c.push(format!("session {j} runs from that disk and ends"));
        let end_meant = self.meant(meant, &base);
        self.recover(end_disk, &end, 2, c, PA, None, &end_meant);
        let prefix = format!("{} {}: ", key.0, cuts::show_name(&key.1));
        for k in 1..=base.reqs.len() {
            if !base.reqs[k - 1].commits_to(&key) {
                continue;
            }
            let (l, pr) = self.session_on(j, PA, &d, promise.clone(), Some(k));
            if !l.died {
                continue;
            }
            let m = self.meant(meant, &l);
            for c2 in self.menu(&l.snap, seed_of(j + 64, k)) {
                if !c2.label.starts_with(&prefix) {
                    continue;
                }
                let mut c = chain.clone();
                c.push(format!(
                    "session {j} runs from that disk and dies before request {k} ({:?}), \
                     crash: {}",
                    base.reqs[k - 1],
                    c2.label
                ));
                self.recover(c2.disk, &pr, 2, c, PA, None, &m);
            }
        }
    }

    /// The second crash after a crash that tore a write: the next session (the same one again
    /// after the last) runs from that disk, and dies before each of its writes to the torn blob
    /// with the complement of the tear on that blob (`cuts.rs`). Two such crashes can assemble the
    /// image an earlier write meant to leave, one that an open in between had dropped.
    fn pair(
        &mut self,
        i: usize,
        d: &Disk,
        promise: &C::Promise,
        chain: &[String],
        tear: &Tear,
        meant: &Meant,
    ) {
        if !self.paired.insert(hash_of(&(i, d, promise, tear))) {
            return;
        }
        let j = if i + 1 < C::sessions(self.script) {
            i + 1
        } else {
            i
        };
        let (base, end) = self.session_on(j, PA, d, promise.clone(), None);
        if let Some(e) = &base.panic {
            let mut c = chain.to_vec();
            c.push(format!("session {j} runs from that disk"));
            self.broken(d, meant, "panic", e.clone(), c, PA);
            return;
        }
        let end_disk = cuts::crash_disks(&base.snap, 0).swap_remove(0).1;
        let mut c = chain.to_vec();
        c.push(format!("session {j} runs from that disk and ends"));
        let end_meant = self.meant(meant, &base);
        self.recover(end_disk, &end, 2, c, PA, None, &end_meant);
        for k in 1..=base.reqs.len() {
            if !matches!(&base.reqs[k - 1], Req::Write(key, ..) if *key == tear.key) {
                continue;
            }
            let (l, pr) = self.session_on(j, PA, d, promise.clone(), Some(k));
            if !l.died {
                continue;
            }
            let m = self.meant(meant, &l);
            for c2 in cuts::crash_menu(&l.snap, seed_of(j + 64, k), Shapes::Complement(tear)) {
                self.stats.pairs += 1;
                let mut c = chain.to_vec();
                c.push(format!(
                    "session {j} runs from that disk and dies before request {k} ({:?}), \
                     crash: {}",
                    base.reqs[k - 1],
                    c2.label
                ));
                self.recover(c2.disk, &pr, 2, c, PA, None, &m);
            }
        }
    }

    /// The open of the next run on `d`, checked, and at depth below the limit cut at every request,
    /// with the complement of `tear`, the tear that made `d`, among the disks of each cut. The
    /// lives of the chain that made `d` meant the units `meant`.
    #[allow(clippy::too_many_arguments)]
    fn recover(
        &mut self,
        d: Disk,
        promise: &C::Promise,
        depth: usize,
        chain: Vec<String>,
        p: u64,
        tear: Option<&Tear>,
        meant: &Meant,
    ) {
        let seen = (hash_of(&d), hash_of(promise), depth);
        if !self.seen.insert(seen) {
            return;
        }
        self.stats.checks += 1;
        let verdict: Arc<Mutex<Option<Verdict>>> = Arc::new(Mutex::new(None));
        let v = verdict.clone();
        let s = self.script;
        let l = self.live(&d, None, move |probe| async move {
            let r = C::check(probe, s, promise).await;
            *v.lock().unwrap() = Some(r);
        });
        let verdict = verdict.lock().unwrap().clone();
        let goes_on = match (verdict, l.panic) {
            (_, Some(e)) => self.broken(&d, meant, "panic", e, chain.clone(), p),
            (Some(Verdict::Broken(class, detail)), None) => {
                let detail = format!("{detail}; promise {promise:?}");
                self.broken(&d, meant, class, detail, chain.clone(), p)
            }
            (None, None) => {
                let detail = "the open never returned".into();
                self.broken(&d, meant, "stuck", detail, chain.clone(), p)
            }
            (Some(Verdict::Holds), None) => true,
        };
        if !goes_on {
            // Another chain may reach the same disk with the units it holds meant.
            self.seen.remove(&seen);
            return;
        }
        if depth >= self.opts.depth || !l.reqs.iter().any(Req::mutates) {
            return;
        }
        // A crash before the first mutation of the open leaves the disk as it was.
        let s = self.script;
        let base = self.live(&d, None, |probe| C::reopen(probe, s));
        let first = base
            .reqs
            .iter()
            .position(Req::mutates)
            .map_or(base.reqs.len(), |i| i + 1);
        for k in first..=base.reqs.len() {
            let l = self.live(&d, Some(k), |probe| C::reopen(probe, s));
            if !l.died {
                continue;
            }
            let m = self.meant(meant, &l);
            let mut menu = self.menu(&l.snap, seed_of(99, k));
            if let (true, Some(t)) = (self.opts.shapes, tear) {
                menu.extend(cuts::crash_menu(
                    &l.snap,
                    seed_of(99, k),
                    Shapes::Complement(t),
                ));
            }
            for c2 in menu {
                if c2.disk == d {
                    continue;
                }
                let mut c = chain.clone();
                c.push(format!(
                    "the open dies before request {k} ({:?}), crash: {}",
                    base.reqs[k - 1],
                    c2.label
                ));
                self.recover(c2.disk, promise, depth + 1, c, p, c2.tear.as_ref(), &m);
            }
        }
    }

    /// The adversary: every crash disk where a copy fails validation, under p_a and p_b, the
    /// copy whole (one crash: the next open takes it as it is) and, when two crashes in a row are
    /// searched, every length its reset can stop at.
    fn adversary(&mut self) {
        for i in 0..C::sessions(self.script) {
            let (base_a, _, _) = self.session(i, PA, None);
            let n = base_a.reqs.len();
            for k in 1..=n + 1 {
                let kk = (k <= n).then_some(k);
                let (la, _, _) = self.session(i, PA, kk);
                let (lb, _, _) = self.session(i, PB, kk);
                if kk.is_some() && !(la.died && lb.died) {
                    continue;
                }
                let va = cuts::crash_disks(&la.snap, seed_of(i, k));
                let vb = cuts::crash_disks(&lb.snap, seed_of(i, k));
                if va.len() != vb.len()
                    || va.iter().zip(&vb).any(|(a, b)| shape(&a.0) != shape(&b.0))
                {
                    continue;
                }
                for idx in 0..va.len() {
                    let (label, a) = &va[idx];
                    let b = &vb[idx].1;
                    let keys: Vec<Key> = a.blobs.keys().filter(|k| C::copy(k)).cloned().collect();
                    for key in keys {
                        let ca = &a.blobs[&key];
                        let Some(cb) = b.blobs.get(&key) else {
                            continue;
                        };
                        if crc::verifies(ca) {
                            continue;
                        }
                        let other = a.blobs.get(&C::other(&key)).cloned().unwrap_or_default();
                        if !other.is_empty() && !crc::verifies(&other) {
                            continue;
                        }
                        let Some(t) = crc::taint(ca, cb, PA, PB) else {
                            continue;
                        };
                        // A prefix shorter than the copy needs the open's reset stopped there:
                        // a second crash, which one crash in a row rules out.
                        let shortest = if self.opts.depth >= 2 { 12 } else { ca.len() };
                        for len in shortest..=ca.len() {
                            self.stats.candidates += 1;
                            let Some(ps) =
                                PINS.iter().find_map(|&pin| crc::solve(&t, len, PA, pin))
                            else {
                                continue;
                            };
                            let prefix = crc::instantiate(&t[..len], ps).expect("solved");
                            let v_prefix = u64::from_be_bytes(prefix[..8].try_into().unwrap());
                            let v_other = if other.len() >= 8 {
                                u64::from_be_bytes(other[..8].try_into().unwrap())
                            } else {
                                0
                            };
                            let left = key.1 == b"left";
                            if !(v_prefix > v_other || (left && v_prefix == v_other)) {
                                continue;
                            }
                            // A whole copy and the same bytes as the prefix of a longer copy are
                            // two runs: the first needs no open, the second a stopped reset.
                            let whole = len == ca.len();
                            if !self
                                .tried
                                .insert(hash_of(&(i, k, &key, &prefix, &other, whole)))
                            {
                                continue;
                            }
                            if self.stats.reruns >= MAX_RERUNS {
                                return;
                            }
                            self.stats.solved += 1;
                            let at = if k <= n {
                                format!(
                                    "session {i} dies before request {k} ({:?})",
                                    base_a.reqs[k - 1]
                                )
                            } else {
                                format!("session {i} ends")
                            };
                            let chain = vec![format!("{at}, crash: {label}")];
                            self.rerun(i, kk, k, idx, &key, &t, len, ps, chain);
                        }
                    }
                }
            }
        }
    }

    /// Run the script again with the solved parameter: the same crash point and cut, then the
    /// open dying at its resize of the copy, stopped at `len`, then the checked open.
    #[allow(clippy::too_many_arguments)]
    fn rerun(
        &mut self,
        i: usize,
        kk: Option<usize>,
        k: usize,
        idx: usize,
        key: &Key,
        t: &[crc::Taint],
        len: usize,
        ps: u64,
        mut chain: Vec<String>,
    ) {
        self.stats.reruns += 1;
        let (l, promise, meant) = self.session(i, ps, kk);
        if kk.is_some() && !l.died {
            self.stats.diverged += 1;
            return;
        }
        let vs = cuts::crash_disks(&l.snap, seed_of(i, k));
        let Some((_, d1)) = vs.get(idx) else {
            self.stats.diverged += 1;
            return;
        };
        let d1 = d1.clone();
        if d1.blobs.get(key) != crc::instantiate(t, ps).as_ref() {
            self.stats.diverged += 1;
            return;
        }
        if d1.blobs.get(key).map(Vec::len) == Some(len) {
            // The copy verifies as the crash left it: one crash, the next open takes it.
            let before = self.found.len();
            self.recover(
                d1.clone(),
                &promise,
                self.opts.depth,
                chain,
                ps,
                None,
                &meant,
            );
            for f in &mut self.found[before..] {
                f.steps = Some(Steps {
                    session: i,
                    crash: (k, d1.clone()),
                    open_crash: None,
                });
            }
            return;
        }
        let s = self.script;
        let base = self.live(&d1, None, |probe| C::reopen(probe, s));
        let Some(pos) = base
            .reqs
            .iter()
            .position(|r| matches!(r, Req::Resize(k2, 0) if k2 == key))
        else {
            self.stats.diverged += 1;
            return;
        };
        let l2 = self.live(&d1, Some(pos + 1), |probe| C::reopen(probe, s));
        let meant = self.meant(&meant, &l2);
        let mut d2 = None;
        for (label, d) in cuts::crash_disks(&l2.snap, seed_of(99, pos + 1)) {
            if d.blobs.get(key).map(Vec::len) == Some(len)
                && d.blobs
                    .iter()
                    .all(|(k2, b)| k2 == key || d1.blobs.get(k2) == Some(b))
            {
                chain.push(format!(
                    "the open dies before request {} ({:?}), crash: {label}",
                    pos + 1,
                    base.reqs[pos]
                ));
                d2 = Some(d);
                break;
            }
        }
        let Some(d2) = d2 else {
            self.stats.diverged += 1;
            return;
        };
        let before = self.found.len();
        self.recover(
            d2.clone(),
            &promise,
            self.opts.depth,
            chain,
            ps,
            None,
            &meant,
        );
        for f in &mut self.found[before..] {
            f.steps = Some(Steps {
                session: i,
                crash: (k, d1.clone()),
                open_crash: Some((pos + 1, d2.clone())),
            });
        }
    }
}

/// A finding's chain in the terms of the differential suite: the session, its crash point and
/// the disk it left, and the crash of the open after it with its disk.
#[derive(Clone, Debug)]
pub(crate) struct Steps {
    pub(crate) session: usize,
    pub(crate) crash: (usize, Disk),
    pub(crate) open_crash: Option<(usize, Disk)>,
}

/// The number the recorder of the differential suite gives the `k`-th request of a life: the
/// requests it counts up to and including that one.
fn recorded_index(reqs: &[Req], k: usize) -> usize {
    reqs[..k].iter().filter(|r| r.recorded()).count()
}

/// A disk as the recorder writes it at a crash point.
fn target_of(d: &Disk) -> crate::storefn::Target {
    d.blobs
        .iter()
        .map(|(k, b)| (k.clone(), Some(b.clone())))
        .collect()
}

/// Whether a crash menu entry is a state the recorder writes: every blob that the shadow holds,
/// no open or remove in flight taking effect.
fn writable(label: &str) -> bool {
    !label.contains("open created") && !label.contains("remove applied")
}

/// The chain of a component's session for the differential suite, from its steps.
fn chain_of<C: Component>(
    script: &C::Script,
    p: u64,
    steps: &Steps,
    start: &Disk,
    reqs1: &[Req],
    reqs2: &[Req],
) -> Option<crate::storefn::Chain> {
    let session = C::chain_session(script, steps.session, p)?;
    let (k, d1) = &steps.crash;
    if !reqs1.get(k - 1)?.recorded() {
        return None;
    }
    let mut crashes = vec![crate::storefn::CrashPoint {
        at: recorded_index(reqs1, *k),
        keep: false,
        reach: None,
        target: Some(Arc::new(target_of(d1))),
    }];
    if let Some((k2, d2)) = &steps.open_crash {
        if !reqs2.get(k2 - 1)?.recorded() {
            return None;
        }
        crashes.push(crate::storefn::CrashPoint {
            at: recorded_index(reqs2, *k2),
            keep: false,
            reach: None,
            target: Some(Arc::new(target_of(d2))),
        });
    }
    Some(crate::storefn::Chain {
        disk0: target_of(start),
        session,
        crashes,
    })
}

/// Random chains of one script: a session, a crash point the recorder counts with a random
/// disk of its classic menu, and half the time a crash of the open after it, the same way.
fn sample<C: Component>(
    script: &C::Script,
    rng: &mut TestRng,
    per: usize,
    out: &mut Vec<(String, crate::storefn::Chain)>,
) {
    let opts = Opts {
        depth: 1,
        adversary: false,
        shapes: false,
    };
    let mut ex = Explorer::<C>::new(script, &opts);
    for _ in 0..per {
        let i = rng.random_range(0..C::sessions(script));
        if C::chain_session(script, i, PA).is_none() {
            continue;
        }
        let (start, start_promise, _) = ex.start(i, PA);
        if C::flushes_pages(script, i, &start_promise) {
            continue;
        }
        let (base, _, _) = ex.session(i, PA, None);
        let ks: Vec<usize> = (1..=base.reqs.len())
            .filter(|&k| base.reqs[k - 1].recorded())
            .collect();
        if ks.is_empty() {
            continue;
        }
        let k = ks[rng.random_range(0..ks.len())];
        let (l, _, _) = ex.session(i, PA, Some(k));
        if !l.died {
            continue;
        }
        let menu: Vec<(String, Disk)> = cuts::crash_disks(&l.snap, seed_of(i, k))
            .into_iter()
            .filter(|(label, _)| writable(label))
            .collect();
        let (label1, d1) = menu[rng.random_range(0..menu.len())].clone();
        let mut steps = Steps {
            session: i,
            crash: (k, d1.clone()),
            open_crash: None,
        };
        let s = ex.script;
        let rb = ex.live(&d1, None, |probe| C::reopen(probe, s));
        let mut label = format!("session {i}, request {k}: {label1}");
        if rng.random_bool(0.5) {
            let ks2: Vec<usize> = (1..=rb.reqs.len())
                .filter(|&k| rb.reqs[k - 1].recorded())
                .collect();
            if !ks2.is_empty() {
                let k2 = ks2[rng.random_range(0..ks2.len())];
                let l2 = ex.live(&d1, Some(k2), |probe| C::reopen(probe, s));
                let menu2: Vec<(String, Disk)> = cuts::crash_disks(&l2.snap, seed_of(99, k2))
                    .into_iter()
                    .filter(|(label, _)| writable(label))
                    .collect();
                if l2.died && !menu2.is_empty() {
                    let (label2, d2) = menu2[rng.random_range(0..menu2.len())].clone();
                    label = format!("{label}; open request {k2}: {label2}");
                    steps.open_crash = Some((k2, d2));
                }
            }
        }
        if let Some(chain) = chain_of::<C>(script, PA, &steps, &start, &base.reqs, &rb.reqs) {
            out.push((label, chain));
        }
    }
}

/// The chain of the first broken promise whose class starts with `class` in `scripts`, with the
/// adversary's parameter, named by its class as reports name it. The adversary's disks verify by
/// coincidence: outside scope as findings, and inputs the differential suite must still agree on.
fn finding_chain<C: Component>(
    scripts: impl Iterator<Item = C::Script>,
    class: &str,
) -> Option<(String, crate::storefn::Chain)> {
    let opts = Opts {
        depth: 2,
        adversary: true,
        shapes: false,
    };
    for script in scripts {
        let (found, _) = search_script::<C>(&script, &opts);
        for f in found {
            let Some(steps) = f.steps.clone().filter(|_| f.class.starts_with(class)) else {
                continue;
            };
            let mut ex = Explorer::<C>::new(&script, &opts);
            let (start, _, _) = ex.start(steps.session, f.p);
            let (base, _, _) = ex.session(steps.session, f.p, None);
            let s = &script;
            let rb = ex.live(&steps.crash.1, None, |probe| C::reopen(probe, s));
            if let Some(chain) = chain_of::<C>(&script, f.p, &steps, &start, &base.reqs, &rb.reqs) {
                return Some((format!("{} in {}", f.name(), C::NAME), chain));
            }
        }
    }
    None
}

/// `count` random scripts of one component from `seed`.
fn scripts<C: Component>(seed: u64, count: usize) -> impl Iterator<Item = C::Script> {
    let mut rng = TestRng::new(seed);
    (0..count).map(move |_| C::script(&mut rng))
}

/// Chains of the crash search for the differential suite (`storefn::chain_case`): the chain of
/// the broken promise each component's search finds first, the chain of a store that never opens
/// again each search finds first (a torn commit that verifies by coincidence and does not
/// decode), the chain of the scripted shrinking commit whose resize a crash stops part way, then random chains
/// of `count` random scripts per component.
///
/// The scripted chain dies at the resize, which is in flight then. Its copy, with the crash one
/// request later, dies at the sync after the resize, which has returned and is not synced: the
/// same disk is a crash state there, and the checker reaches it through the shrinking branch of
/// `reachCut` (`Differential/Check.lean`). No case reaches its growing branch: the functions the
/// suite calls resize a blob only to shrink it (a metadata copy, the paged writer's trim and
/// truncate).
pub(crate) fn chains(seed: u64, count: usize) -> Vec<(String, crate::storefn::Chain)> {
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let mut out = Vec::new();
    out.extend(finding_chain::<metadata::Meta>(
        scripts::<metadata::Meta>(seed, 200),
        "lost",
    ));
    out.extend(finding_chain::<journal::Jour>(
        scripts::<journal::Jour>(seed, 200),
        "lost",
    ));
    let stuck = scripts::<metadata::Meta>(seed, 200);
    out.extend(finding_chain::<metadata::Meta>(stuck, "open-error"));
    let stuck = scripts::<journal::Jour>(seed, 200);
    out.extend(finding_chain::<journal::Jour>(stuck, "open-error"));
    if let Some((name, chain)) = finding_chain::<metadata::Meta>(
        std::iter::once(metadata::Meta::shrink_script()),
        "lost: a resize stopped part way",
    ) {
        let later = match &chain.session {
            crate::storefn::Session::Meta(ops) => Some(crate::storefn::Chain {
                disk0: chain.disk0.clone(),
                session: crate::storefn::Session::Meta(ops.clone()),
                crashes: (chain.crashes.iter().enumerate())
                    .map(|(i, c)| crate::storefn::CrashPoint {
                        at: if i == 0 { c.at + 1 } else { c.at },
                        ..c.clone()
                    })
                    .collect(),
            }),
            crate::storefn::Session::Journal(_) => None,
        };
        out.push((name.clone(), chain));
        out.extend(later.map(|c| (format!("{name}, the crash one request later"), c)));
    }
    let mut rng = TestRng::new(seed);
    for _ in 0..count {
        let script = metadata::Meta::script(&mut rng);
        sample::<metadata::Meta>(&script, &mut rng, 3, &mut out);
        let script = journal::Jour::script(&mut rng);
        sample::<journal::Jour>(&script, &mut rng, 3, &mut out);
    }
    std::panic::set_hook(hook);
    out
}

/// A broken promise named by how the last crash of its chain left the disk: the open's reset of
/// a copy (a resize to 0) stopped part way, another resize stopped part way, a write that landed
/// in part, a write that landed the complement of an earlier tear, or whole requests only. A
/// chain of two crashes says so unless the cut is a reset, which only the open's crash after a
/// first one can stop, or a complement, which needs a first tear.
fn mechanism(class: &'static str, chain: &[String]) -> &'static str {
    let cut = chain
        .last()
        .and_then(|c| c.split_once("crash: "))
        .map_or("", |(_, cut)| cut);
    let two = chain.len() >= 2;
    let how = if two && cut.contains("->0 stops at ") {
        "reset"
    } else if cut.contains(" stops at ") {
        "resize"
    } else if cut.contains(" the complement of ") {
        "complement"
    } else if cut.contains(" lands ") || cut.contains(" torn #") {
        "torn"
    } else {
        "whole"
    };
    match (class, how, two) {
        ("lost", "reset", _) => "lost: a reset stopped part way",
        ("lost", "resize", false) => "lost: a resize stopped part way",
        ("lost", "resize", true) => "lost: a resize stopped part way, after a crash",
        ("lost", "complement", _) => "lost: complementary torn writes",
        ("lost", "torn", false) => "lost: a torn write",
        ("lost", "torn", true) => "lost: a torn write, after a crash",
        ("lost", _, false) => "lost: whole requests",
        ("lost", _, true) => "lost: whole requests, after a crash",
        ("open-error", "reset", _) => "open-error: a reset stopped part way",
        ("open-error", "resize", false) => "open-error: a resize stopped part way",
        ("open-error", "resize", true) => "open-error: a resize stopped part way, after a crash",
        ("open-error", "complement", _) => "open-error: complementary torn writes",
        ("open-error", "torn", false) => "open-error: a torn write",
        ("open-error", "torn", true) => "open-error: a torn write, after a crash",
        ("open-error", _, false) => "open-error: whole requests",
        ("open-error", _, true) => "open-error: whole requests, after a crash",
        ("garbage", "reset", _) => "garbage: a reset stopped part way",
        ("garbage", "resize", false) => "garbage: a resize stopped part way",
        ("garbage", "resize", true) => "garbage: a resize stopped part way, after a crash",
        ("garbage", "complement", _) => "garbage: complementary torn writes",
        ("garbage", "torn", false) => "garbage: a torn write",
        ("garbage", "torn", true) => "garbage: a torn write, after a crash",
        ("garbage", _, false) => "garbage: whole requests",
        ("garbage", _, true) => "garbage: whole requests, after a crash",
        (other, _, _) => other,
    }
}

/// The cut of a menu label without the blob it names: a blob name may hold the parameter (a
/// journal blob is named by its index), so two menus pair by their cuts.
fn shape(label: &str) -> &str {
    label.split_once(": ").map_or(label, |(_, cut)| cut)
}

/// The seed of the torn-write masks of a crash point.
fn seed_of(i: usize, k: usize) -> u64 {
    (i as u64) << 32 | k as u64
}

/// The findings of one script: the crash points, then the adversary.
fn search_script<C: Component>(script: &C::Script, opts: &Opts) -> (Vec<Found>, Stats) {
    let mut ex = Explorer::<C>::new(script, opts);
    ex.explore();
    if opts.adversary && C::free(script) {
        ex.adversary();
    }
    (ex.found, ex.stats)
}

/// The smallest script that still shows the class named `name` ([Found::name]).
fn shrink<C: Component>(mut script: C::Script, name: &str, opts: &Opts) -> (C::Script, Found) {
    let mut found = search_script::<C>(&script, opts)
        .0
        .into_iter()
        .find(|f| f.name() == name)
        .expect("the class reproduces");
    'outer: for _ in 0..64 {
        for smaller in C::smaller(&script) {
            if let Some(f) = search_script::<C>(&smaller, opts)
                .0
                .into_iter()
                .find(|f| f.name() == name)
            {
                script = smaller;
                found = f;
                continue 'outer;
            }
        }
        break;
    }
    (script, found)
}

/// One class of broken promise a search found.
#[derive(Clone, Debug)]
pub struct Finding {
    /// The class: "lost" (the documented promise) or "open-error", each with how the chain left
    /// the disk, or "garbage", "panic", "stuck", "harness". A class that rests on a unit passing
    /// its checksum by coincidence reads "outside scope: checksum coincidence (<class>)".
    pub class: String,
    /// The number of the script, from 0, that first showed it.
    pub script: usize,
    /// The smallest script, its chain of crashes and what the last open returned.
    pub text: String,
}

impl Finding {
    /// Whether the class breaks the promise in scope: not a checksum coincidence.
    pub fn in_scope(&self) -> bool {
        !self.class.starts_with("outside scope")
    }
}

/// What a search did.
#[derive(Clone, Debug, Default)]
pub struct SearchReport {
    pub scripts: usize,
    pub stats: Stats,
    pub seconds: f64,
    pub findings: Vec<Finding>,
}

/// How a search reports what it finds.
#[derive(Clone, Copy)]
struct Report {
    /// End at the first script that breaks the documented promise in scope (class "lost").
    stop: bool,
    /// Shrink each class to the smallest script that still shows it, and print progress.
    shrink: bool,
}

fn run<C: Component>(seed: u64, count: usize, opts: &Opts, how: Report) -> SearchReport {
    run_scripts::<C>(scripts::<C>(seed, count).collect(), opts, how)
}

/// The threads a search runs scripts on: SEARCH_THREADS, else 4.
fn threads() -> usize {
    std::env::var("SEARCH_THREADS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(4usize)
        .max(1)
}

/// Search every script, on [threads] threads. The report is the same as one thread's: scripts
/// are taken in order, and their findings are merged in script order.
fn run_scripts<C: Component>(scripts: Vec<C::Script>, opts: &Opts, how: Report) -> SearchReport {
    let started = Instant::now();
    let n = scripts.len();
    let next = AtomicUsize::new(0);
    let done = AtomicUsize::new(0);
    // The first script that breaks the promise in scope, when the search stops there.
    let stop_at = AtomicUsize::new(usize::MAX);
    let results: Vec<Mutex<Option<(Vec<Found>, Stats)>>> =
        (0..n).map(|_| Mutex::new(None)).collect();
    std::thread::scope(|scope| {
        for _ in 0..threads().min(n.max(1)) {
            scope.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    if i >= n || i > stop_at.load(Ordering::SeqCst) {
                        break;
                    }
                    let (found, stats) = search_script::<C>(&scripts[i], opts);
                    let lost = found
                        .iter()
                        .any(|f| f.coincidence.is_none() && f.class.starts_with("lost"));
                    if how.stop && lost {
                        stop_at.fetch_min(i, Ordering::SeqCst);
                    }
                    *results[i].lock().unwrap() = Some((found, stats));
                    let d = done.fetch_add(1, Ordering::SeqCst) + 1;
                    if how.shrink && d % 100 == 0 {
                        eprintln!(
                            "{}: {d} of {n} scripts, {:.1} s",
                            C::NAME,
                            started.elapsed().as_secs_f64()
                        );
                    }
                }
            });
        }
    });
    let last = stop_at.load(Ordering::SeqCst);
    let mut report = SearchReport::default();
    for (i, slot) in results.into_iter().enumerate() {
        if i > last {
            break;
        }
        let Some((found, stats)) = slot.into_inner().unwrap() else {
            break;
        };
        report.scripts = i + 1;
        report.stats.add(&stats);
        for f in found {
            let name = f.name();
            if report.findings.iter().any(|x| x.class == name) {
                continue;
            }
            let (script, f, shrunk) = if how.shrink {
                eprintln!(
                    "{} script {i}: {name} after {:.1} s, shrinking",
                    C::NAME,
                    started.elapsed().as_secs_f64()
                );
                let (small, f) = shrink::<C>(scripts[i].clone(), &name, opts);
                (small, f, " (shrunk)")
            } else {
                (scripts[i].clone(), f, "")
            };
            let why = match &f.coincidence {
                Some(w) => format!("coincidence: {w}\n"),
                None => String::new(),
            };
            let text = format!(
                "{} script {i}{shrunk}:\n{}\nchain:\n  {}\nresult: {}\n{why}",
                C::NAME,
                C::show(&script, f.p),
                f.chain.join("\n  "),
                f.detail
            );
            if how.shrink {
                eprintln!("FINDING {name}:\n{text}");
            }
            report.findings.push(Finding {
                class: name,
                script: i,
                text,
            });
        }
    }
    report.seconds = started.elapsed().as_secs_f64();
    report
}

/// Search `count` random scripts of one component ("metadata", "journal" or "paged") from
/// `seed`, two crashes in a row, the adversary off. With `stop`, the search ends at the first
/// script that breaks the documented promise in scope (class "lost"). Every class found until then
/// is reported, each shrunk. "metadata-shrink" is one fixed script of the metadata store whose last
/// commit shrinks a copy that holds the free key ([metadata::Meta::shrink_script]). Its seed and
/// count are not read.
pub fn crash_search(component: &str, seed: u64, count: usize, stop: bool) -> SearchReport {
    crash_search_at(component, seed, count, stop, 2, false)
}

/// [crash_search] with at most `depth` crashes in a row before the checked open (1 keeps only the
/// promises a single crash breaks), and the adversary of `crc.rs` when `adversary` is set: its
/// classes read "outside scope: checksum coincidence".
pub fn crash_search_at(
    component: &str,
    seed: u64,
    count: usize,
    stop: bool,
    depth: usize,
    adversary: bool,
) -> SearchReport {
    search(
        component,
        seed,
        count,
        depth,
        adversary,
        Report { stop, shrink: true },
    )
}

fn search(
    component: &str,
    seed: u64,
    count: usize,
    depth: usize,
    adversary: bool,
    how: Report,
) -> SearchReport {
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let opts = Opts {
        depth,
        adversary,
        shapes: true,
    };
    let r = match component {
        "metadata" => run::<metadata::Meta>(seed, count, &opts, how),
        "metadata-shrink" => {
            run_scripts::<metadata::Meta>(vec![metadata::Meta::shrink_script()], &opts, how)
        }
        "journal" => run::<journal::Jour>(seed, count, &opts, how),
        "paged" => run::<paged::Paged>(seed, count, &opts, how),
        other => panic!("unknown component {other}"),
    };
    std::panic::set_hook(hook);
    r
}

/// The standing check of the crash search (`run.sh`, `search.expected`). Each line of
/// `expected` names one bounded search and one class of broken promise it shows, or `none`:
///
/// ```text
///  <component> <crashes> <seed> <scripts> [adversary] | <class>
/// ```
///
/// Runs each search the lines name over all its scripts, without shrinking, the adversary on
/// where the line says so. Returns a summary line per search, then one line per difference: `+`
/// a class the search showed that no line lists, with the first script that showed it, `-` a
/// listed class it did not show.
pub fn check_classes(expected: &str) -> (Vec<String>, Vec<String>) {
    type Run = (String, usize, u64, usize, bool);
    let mut want: BTreeMap<Run, BTreeSet<String>> = BTreeMap::new();
    for line in expected.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parsed = line.split_once(" | ").and_then(|(run, class)| {
            let f: Vec<&str> = run.split_whitespace().collect();
            let (component, crashes, seed, scripts, adversary) = match f[..] {
                [c, k, s, n] => (c, k, s, n, false),
                [c, k, s, n, "adversary"] => (c, k, s, n, true),
                _ => return None,
            };
            let key = (
                component.to_string(),
                crashes.parse().ok()?,
                seed.parse().ok()?,
                scripts.parse().ok()?,
                adversary,
            );
            Some((key, class.trim()))
        });
        let Some((key, class)) = parsed else {
            panic!("not <component> <crashes> <seed> <scripts> [adversary] | <class>: {line}");
        };
        let classes = want.entry(key).or_default();
        if class != "none" {
            classes.insert(class.to_string());
        }
    }
    let (mut summary, mut diff) = (Vec::new(), Vec::new());
    for ((component, crashes, seed, scripts, adversary), classes) in &want {
        let how = Report {
            stop: false,
            shrink: false,
        };
        let r = search(component, *seed, *scripts, *crashes, *adversary, how);
        let mode = if *adversary { " adversary" } else { "" };
        let run = format!("{component} {crashes} {seed} {scripts}{mode}");
        summary.push(format!(
            "{run}: {} lives, {} checked opens, {} complements, {} reruns, {} discarded \
             (checksum coincidence), {:.1} s, {} classes",
            r.stats.lives,
            r.stats.checks,
            r.stats.pairs,
            r.stats.reruns,
            r.stats.discarded,
            r.seconds,
            r.findings.len()
        ));
        for f in &r.findings {
            if !classes.contains(&f.class) {
                diff.push(format!(
                    "+ {run} | {} (first at script {}):\n{}",
                    f.class, f.script, f.text
                ));
            }
        }
        for c in classes {
            if !r.findings.iter().any(|f| &f.class == c) {
                diff.push(format!("- {run} | {c}"));
            }
        }
    }
    (summary, diff)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The copy of the metadata cut case (`crc.rs`): version 3, the entry (1, 5), then four bytes
    /// that make the 29 bytes verify. No write issued them.
    fn cut_copy() -> Vec<u8> {
        let mut c = Vec::new();
        c.extend(3u64.to_be_bytes());
        c.extend(1u64.to_be_bytes());
        c.push(8);
        c.extend(5u64.to_be_bytes());
        c.extend(0x4ADE_24D3u32.to_be_bytes());
        c
    }

    fn disk(key: &Key, bytes: Vec<u8>) -> Disk {
        Disk {
            blobs: BTreeMap::from([(key.clone(), bytes)]),
            parts: BTreeSet::from([key.0.clone()]),
        }
    }

    /// A copy that passes its checksum is a coincidence until an issued write meant it.
    #[test]
    fn a_verifying_copy_no_write_meant_is_a_coincidence() {
        let c = cut_copy();
        assert!(crc::verifies(&c));
        let script = metadata::Meta::shrink_script();
        let opts = Opts {
            depth: 1,
            adversary: false,
            shapes: true,
        };
        let ex = Explorer::<metadata::Meta>::new(&script, &opts);
        let key: Key = ("meta".into(), b"left".to_vec());
        let d = disk(&key, c.clone());
        let mut meant = Meant::default();
        assert!(ex.coincidence(&d, &meant).is_some());

        // The same bytes with a longer tail behind them, as a write meant: still a coincidence,
        // the checksum covers the end of what the write wrote.
        let mut longer = c.clone();
        longer.extend([7, 7]);
        ex.learn(&mut meant, &[(key.clone(), longer, c.len() + 2)]);
        assert!(ex.coincidence(&d, &meant).is_some());

        // A write that meant exactly these bytes.
        ex.learn(&mut meant, &[(key, c.clone(), c.len())]);
        assert!(ex.coincidence(&d, &meant).is_none());
    }

    /// A broken promise on a disk with a coincidence: discarded and counted with the adversary
    /// off, a class outside scope with it on.
    #[test]
    fn a_coincidence_is_discarded_or_outside_scope() {
        let script = metadata::Meta::shrink_script();
        let key: Key = ("meta".into(), b"right".to_vec());
        let d = disk(&key, cut_copy());
        for adversary in [false, true] {
            let opts = Opts {
                depth: 1,
                adversary,
                shapes: true,
            };
            let mut ex = Explorer::<metadata::Meta>::new(&script, &opts);
            let cut = "session 0 ends, crash: meta right: m0 write 0+29 lands 29 bytes";
            let chain = vec![cut.to_string()];
            let meant = Meant::default();
            let goes_on = ex.broken(&d, &meant, "lost", "the open returned {}".into(), chain, PA);
            assert_eq!(goes_on, adversary);
            if adversary {
                assert_eq!(ex.stats.discarded, 0);
                let names: Vec<String> = ex.found.iter().map(Found::name).collect();
                assert_eq!(
                    names,
                    ["outside scope: checksum coincidence (lost: a torn write)"]
                );
            } else {
                assert_eq!(ex.stats.discarded, 1);
                assert!(ex.found.is_empty());
                let first = ex.stats.first_discarded.as_ref().expect("a discarded run");
                assert!(first.contains("no write of the chain meant"));
            }
        }
    }

    /// A page whose valid slot no mutation meant is a coincidence. The bytes past the length the
    /// slot covers do not count.
    #[test]
    fn a_page_slot_no_write_meant_is_a_coincidence() {
        let key: Key = ("paged".into(), b"blob".to_vec());
        let ps_of = |s: &paged::Script| match paged::Paged::format(s, &key) {
            Format::Pages(ps) => ps as usize,
            other => panic!("not pages: {other:?}"),
        };
        let script = (1..)
            .map(|seed| paged::Paged::script(&mut TestRng::new(seed)))
            .find(|s| ps_of(s) >= 8)
            .expect("a script with pages of 8 bytes or more");
        let ps = ps_of(&script);
        let data: Vec<u8> = (1..=ps as u8).collect();
        let page = pages::page(&data[..ps / 2 + 1], ps);
        assert!(pages::validated(&page).is_some());
        let opts = Opts {
            depth: 1,
            adversary: false,
            shapes: true,
        };
        let ex = Explorer::<paged::Paged>::new(&script, &opts);
        let d = disk(&key, page.clone());
        let mut meant = Meant::default();
        assert!(ex.coincidence(&d, &meant).is_some());
        let mut written = page.clone();
        written[ps - 1] ^= 0xFF;
        ex.learn(&mut meant, &[(key, written, page.len())]);
        assert!(ex.coincidence(&d, &meant).is_none());
    }
}
