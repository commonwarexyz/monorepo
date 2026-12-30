//! Twins campaign runs that start a production engine on a mid-run copy of a
//! validator's storage.
//!
//! The run is the TwinsCampaign run (`N4F1C3`, one compromised identity with two
//! engines). The difference is how the two engines of the compromised identity,
//! the copied identity, are composed:
//!
//! - [`Twin`]: the first instance starts at genesis. Once it holds a certificate
//!   for [`Plan::copy_view`], it is stopped, its storage partition is copied, and
//!   it starts again on its own storage. Once it holds a certificate for
//!   [`Plan::start_view`], the second instance starts on the copy and both run
//!   from then on, split by the Twins rounds of the generated case.
//! - [`StaleRestart`]: as [`Twin`] up to [`Plan::start_view`]; then the first
//!   instance is stopped for good and the second instance replaces it on the
//!   (older) copy. No Twins split happens in the whole run.
//!
//! Only correct production engines run. The harness creates, changes and sends
//! no message; it drops messages only for an instance that is not running.
//!
//! The run ends with the checks of the campaign target (with the copied identity
//! as the only Byzantine identity) and two more:
//!
//! - N1: when the second instance starts, no engine that ran so far holds
//!   evidence against any identity (panic message starts with
//!   `storage copy: evidence before the second instance`).
//! - N2: no vote of the copied identity, as any engine recorded it, conflicts
//!   with a vote the copy holds. The copy's votes are the notarize, nullify and
//!   finalize votes in the voter journal of the copied partition, read right
//!   after the copy. A conflict is a notarize vote for another payload than a
//!   copied notarize vote of the same view, a finalize vote for another payload
//!   than a copied finalize vote of the same view, a finalize vote in a view of
//!   a copied nullify vote, or a nullify vote in a view of a copied finalize
//!   vote (panic message starts with
//!   `storage copy: conflicting votes in the copied history`). Votes the first
//!   instance signs after the copy are not in the copy, so they never conflict
//!   with it by themselves: the second instance may decide otherwise in a view
//!   the copy holds no vote for.
//!
//! After those checks the run stops the task of E2 to E8 and the running
//! generations of the copied identity (`Setup::quiesce`) before the state
//! bounds read the runtime's open blobs, so no copy, read or recovery of theirs
//! is in flight there.

#[cfg(any(feature = "mocks", test))]
use crate::{TwinsRole, run_twins_with_copy};
use arbitrary::{Arbitrary, Unstructured};
use commonware_consensus::{
    simplex::{mocks::twins, types::Activity},
    twins::RoundScenario,
    types::View,
};
#[cfg(any(feature = "mocks", test))]
use commonware_consensus_fuzz_core::knobs::reject_override;
#[cfg(any(feature = "mocks", test))]
use commonware_consensus_fuzz_core::{FUZZ_LOG_ENV, N4F1C3};
use commonware_consensus_fuzz_core::{
    JournaledVotes, PublicKeyOf, TwinsElector,
    framing::{FramedInput, catalog},
    journaled_votes, simplex,
    simplex_audit::RecordingReporter,
};
use commonware_cryptography::{Hasher as _, Sha256, sha256::Digest as Sha256Digest};
use commonware_p2p::{Message, Receiver};
use commonware_runtime::{
    Blob as _, Clock as _, Error as StorageError, Handle, ReadOptions, Spawner as _, Storage as _,
    Supervisor as _, WriteOptions, deterministic, reschedule,
};
use commonware_utils::sync::Mutex;
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    fmt,
    future::Future,
    num::NonZeroUsize,
    panic,
    sync::Arc,
    time::Duration,
};

/// How the second instance of the copied identity is composed with the first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// The second instance runs next to the first one.
    Twin,
    /// The second instance replaces the first one, which stops for good.
    StaleRestart,
}

/// A composition method, chosen at compile time by a fuzz target.
pub trait Method {
    /// The composition this method runs.
    const KIND: Kind;
}

/// [`Kind::Twin`]: a twin from a mid-run copy.
pub struct Twin;

impl Method for Twin {
    const KIND: Kind = Kind::Twin;
}

/// [`Kind::StaleRestart`]: a restart on a stale copy.
pub struct StaleRestart;

impl Method for StaleRestart {
    const KIND: Kind = Kind::StaleRestart;
}

/// The largest plan value [`FuzzInput::plan`] decodes to.
pub const PLAN_MAX: u8 = 31;

/// The views at which the copy may be taken, selected by `plan % 8` (before
/// rounding up to a whole term).
pub const COPY_VIEWS: [u64; 8] = [2, 3, 4, 6, 8, 12, 16, 24];

/// Simulated time between two checks of the first instance's certificates.
pub const POLL: Duration = Duration::from_millis(50);

/// Most retries of a failed open of a source blob in [`copy_partition`], 1 ms apart.
pub const COPY_OPEN_RETRIES: u32 = 1_000;

/// Most 1 ms checks for a stopped engine to give back its receivers.
const LEASE_CHECKS: u32 = 10_000;

/// When the copy is taken and when the second instance starts, in views.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    /// Terms the first instance runs before the copy: `ceil(COPY_VIEWS[plan % 8] / t)`.
    pub before_terms: u64,
    /// Terms between the copy and the start of the second instance: `plan / 8` for
    /// [`Kind::Twin`] (0 to 3), `1 + plan / 8` for [`Kind::StaleRestart`] (1 to 4).
    pub delay_terms: u64,
    /// `before_terms * t`, the last view of term `before_terms`. The copy is taken
    /// once the first instance holds a certificate for this view.
    pub copy_view: u64,
    /// `copy_view + delay_terms * t`. The second instance starts once the first
    /// instance holds a certificate for this view.
    pub start_view: u64,
}

impl Plan {
    /// The plan of plan value `plan` (`0..=PLAN_MAX`; larger values are reduced
    /// modulo `PLAN_MAX + 1`) for composition `kind` and effective term length `t`
    /// (at least 1).
    pub fn new(plan: u8, kind: Kind, t: u64) -> Self {
        let plan = u64::from(plan % (PLAN_MAX + 1));
        let t = t.max(1);
        let before_terms = COPY_VIEWS[(plan % 8) as usize].div_ceil(t);
        let delay_terms = match kind {
            Kind::Twin => plan / 8,
            Kind::StaleRestart => 1 + plan / 8,
        };
        let copy_view = before_terms * t;
        Self {
            before_terms,
            delay_terms,
            copy_view,
            start_view: copy_view + delay_terms * t,
        }
    }
}

/// Input of the storage-copy targets: the framed input of
/// [`catalog::StorageCopy`] (5 bytes, then the runtime tape).
///
/// `plan` is the plan of its `StorageCopyExt` (`0..=PLAN_MAX`; the empty input
/// gives 0), and `base` the shared input of its other extensions, which have no
/// Byzantine strategy and no withheld block.
#[derive(Clone, Debug)]
pub struct FuzzInput {
    /// The plan value of [`Plan::new`], `0..=PLAN_MAX`.
    pub plan: u8,
    /// The run fields. The run overrides the partition (connected), the
    /// configuration (`N4F1C3`) and the certify choice (always) as every Twins
    /// target does; its runtime tape seeds the runtime and the Twins case
    /// choice.
    pub base: commonware_consensus_fuzz_core::FuzzInput,
}

impl FuzzInput {
    /// The input of a framed storage copy input.
    pub fn from_framed(framed: FramedInput<catalog::StorageCopy>) -> Self {
        let plan = framed.extensions.2.plan;
        Self {
            plan,
            base: framed.into_fuzz_input(),
        }
    }
}

impl Arbitrary<'_> for FuzzInput {
    fn arbitrary(u: &mut Unstructured<'_>) -> arbitrary::Result<Self> {
        FramedInput::<catalog::StorageCopy>::arbitrary(u).map(Self::from_framed)
    }
}

/// The Twins scenario of a storage-copy run, with `n` participants (`1..=63`) and
/// `all = (1 << n) - 1`.
///
/// - [`Kind::Twin`]: `before_terms + delay_terms` rounds, round `r` (from 0) led by
///   `r % n` with primary mask `all` and secondary mask `0`, then every round of
///   `generated` in order.
/// - [`Kind::StaleRestart`]: `before_terms + delay_terms` rounds, round `r` led by
///   `r % n` with both masks `all`, and no round of `generated`.
pub fn scenario(kind: Kind, plan: &Plan, n: usize, generated: &twins::Scenario) -> twins::Scenario {
    let all = (1u64 << n) - 1;
    let prefix = plan.before_terms + plan.delay_terms;
    let mut rounds = Vec::new();
    for r in 0..prefix {
        let leader = (r % n as u64) as usize;
        rounds.push(match kind {
            Kind::Twin => RoundScenario::new(leader, all, 0),
            Kind::StaleRestart => RoundScenario::new(leader, all, all),
        });
    }
    if kind == Kind::Twin {
        rounds.extend(generated.rounds().iter().copied());
    }
    twins::Scenario::new(rounds)
}

/// What [`copy_partition`] copied.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CopyStats {
    /// The blob names of the source partition, in the order of `Storage::scan`.
    pub blobs: Vec<Vec<u8>>,
    /// The sum of the copied blobs' lengths.
    pub bytes: u64,
    /// Failed opens of a source blob that were tried again.
    pub open_retries: u32,
}

/// Copies every blob of partition `from` into partition `to`.
///
/// Uses only `Storage::scan`, `Storage::open`, `Blob::read_at`, `Blob::write_at`
/// and `Blob::sync`. After it returns, `to` holds a synced blob for every name of
/// `from`, with the same length and bytes. A blob has one handle at a time, so no
/// engine may hold a blob of `from` (a failed source open is tried again after
/// 1 ms, at most [`COPY_OPEN_RETRIES`] times). A missing `from` partition gives no
/// blobs and 0 bytes.
///
/// # Panics
///
/// On any other storage error, with a message that starts with `storage copy:`.
pub async fn copy_partition(context: &deterministic::Context, from: &str, to: &str) -> CopyStats {
    let names = match context.scan(from).await {
        Ok(names) => names,
        Err(StorageError::PartitionMissing(_)) => return CopyStats::default(),
        Err(err) => panic!("storage copy: cannot scan partition {from}: {err:?}"),
    };
    let mut stats = CopyStats::default();
    for name in &names {
        let mut tries = 0u32;
        let (source, len) = loop {
            match context.open(from, name).await {
                Ok(opened) => break opened,
                Err(err) => {
                    tries += 1;
                    assert!(
                        tries <= COPY_OPEN_RETRIES,
                        "storage copy: cannot open the source blob {name:?}: {err:?}"
                    );
                    stats.open_retries += 1;
                    context.sleep(Duration::from_millis(1)).await;
                }
            }
        };
        let (destination, _) = context.open(to, name).await.unwrap_or_else(|err| {
            panic!("storage copy: cannot open the destination blob: {err:?}")
        });
        if len > 0 {
            let data = source
                .read_at(0, len as usize, ReadOptions::default())
                .await
                .unwrap_or_else(|err| panic!("storage copy: read failed: {err:?}"));
            destination
                .write_at(0, data, WriteOptions::default())
                .await
                .unwrap_or_else(|err| panic!("storage copy: write failed: {err:?}"));
        }
        destination
            .sync()
            .await
            .unwrap_or_else(|err| panic!("storage copy: sync failed: {err:?}"));
        stats.bytes += len;
    }
    stats.blobs = names;
    stats
}

/// A receiver that outlives the engines that read from it. `Some` while no
/// [`Leased`] holds it.
pub type Slot<R> = Arc<Mutex<Option<R>>>;

/// A [`Slot`] holding `receiver`.
pub(crate) fn slot<R>(receiver: R) -> Slot<R> {
    Arc::new(Mutex::new(Some(receiver)))
}

/// One holder's lease of the receiver in a [`Slot`].
///
/// Passes `recv` and `capacity` to the held receiver. Dropping it puts the
/// receiver back into the slot.
pub struct Leased<R: Receiver> {
    slot: Slot<R>,
    inner: Option<R>,
}

impl<R: Receiver> Leased<R> {
    /// Takes the receiver out of `slot`.
    ///
    /// # Panics
    ///
    /// When the slot is empty (another lease holds the receiver).
    pub fn take(slot: &Slot<R>) -> Self {
        let inner = slot.lock().take();
        assert!(
            inner.is_some(),
            "storage copy: the receiver is still leased"
        );
        Self {
            slot: slot.clone(),
            inner,
        }
    }
}

impl<R: Receiver> Drop for Leased<R> {
    fn drop(&mut self) {
        *self.slot.lock() = self.inner.take();
    }
}

impl<R: Receiver> fmt::Debug for Leased<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Leased").finish_non_exhaustive()
    }
}

impl<R: Receiver> Receiver for Leased<R> {
    type Error = R::Error;
    type Name = R::Name;

    fn recv(&mut self) -> impl Future<Output = Result<Message<Self::Name>, Self::Error>> + Send {
        self.inner.as_mut().expect("leased receiver").recv()
    }

    fn capacity(&self) -> NonZeroUsize {
        self.inner.as_ref().expect("leased receiver").capacity()
    }
}

/// Spawns a task that reads and drops everything `slot`'s receiver yields.
fn spawn_drain<R: Receiver>(context: deterministic::Context, slot: Slot<R>) -> Handle<()> {
    context.spawn(move |_| async move {
        let mut receiver = Leased::take(&slot);
        while receiver.recv().await.is_ok() {}
    })
}

/// One engine of the copied identity: its partition, its channel halves and a
/// function that starts a production engine on them.
pub(crate) trait Instance: Send + 'static {
    /// Starts engine generation `generation` on the instance's partition.
    fn start(&mut self, generation: u64) -> Handle<()>;
    /// Spawns tasks that read and drop every message of the instance's channels.
    fn drain(&self) -> Vec<Handle<()>>;
    /// Whether every receiver is back in its slot.
    fn idle(&self) -> bool;
}

/// The [`Instance`] of one engine identity half.
pub(crate) struct Engine<VS, VR: Receiver, CS, CR: Receiver, RS, RR: Receiver, F> {
    pub(crate) context: deterministic::Context,
    pub(crate) partition: String,
    pub(crate) vote: (VS, Slot<VR>),
    pub(crate) certificate: (CS, Slot<CR>),
    pub(crate) resolver: (RS, Slot<RR>),
    pub(crate) start: F,
}

impl<VS, VR, CS, CR, RS, RR, F> Instance for Engine<VS, VR, CS, CR, RS, RR, F>
where
    VS: Clone + Send + 'static,
    VR: Receiver,
    CS: Clone + Send + 'static,
    CR: Receiver,
    RS: Clone + Send + 'static,
    RR: Receiver,
    F: FnMut(
            deterministic::Context,
            String,
            (VS, Leased<VR>),
            (CS, Leased<CR>),
            (RS, Leased<RR>),
        ) -> Handle<()>
        + Send
        + 'static,
{
    fn start(&mut self, generation: u64) -> Handle<()> {
        (self.start)(
            self.context
                .child("engine")
                .with_attribute("generation", generation),
            self.partition.clone(),
            (self.vote.0.clone(), Leased::take(&self.vote.1)),
            (
                self.certificate.0.clone(),
                Leased::take(&self.certificate.1),
            ),
            (self.resolver.0.clone(), Leased::take(&self.resolver.1)),
        )
    }

    fn drain(&self) -> Vec<Handle<()>> {
        vec![
            spawn_drain(self.context.child("drain_vote"), self.vote.1.clone()),
            spawn_drain(
                self.context.child("drain_certificate"),
                self.certificate.1.clone(),
            ),
            spawn_drain(
                self.context.child("drain_resolver"),
                self.resolver.1.clone(),
            ),
        ]
    }

    fn idle(&self) -> bool {
        self.vote.1.lock().is_some()
            && self.certificate.1.lock().is_some()
            && self.resolver.1.lock().is_some()
    }
}

/// Waits until a stopped instance has given back its receivers.
async fn wait_idle(context: &deterministic::Context, instance: &mut dyn Instance) {
    let mut checks = 0u32;
    while !instance.idle() {
        checks += 1;
        assert!(
            checks <= LEASE_CHECKS,
            "storage copy: a stopped engine kept its receivers"
        );
        context.sleep(Duration::from_millis(1)).await;
    }
}

/// A fault planted into one run, for the negative controls of the checks.
/// [`fuzz`] and [`run`] plant none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Plant {
    /// Before N1 reads, an empty entry under the key of participant 0 goes into
    /// the `faults` map of the honest reporter with the highest participant index.
    /// N1 must fire.
    EvidenceBeforeSecond,
    /// When the end checks start, a vote of the copied identity that conflicts
    /// with the copy's lowest-view vote goes into the honest reporter with the
    /// highest participant index: a notarize vote for the SHA-256 digest of
    /// `plant` when that vote is a notarize vote, a finalize vote for it when
    /// that vote is a nullify vote, and a nullify vote when it is a finalize
    /// vote. Nothing is added when the copy holds no vote. N2 must fire.
    ConflictInCopiedHistory,
    /// The recorded vote check of the campaign target gets an empty Byzantine set
    /// in place of the copied identity.
    NoByzantineIdentity,
}

/// What one storage-copy run did. Filled when the end checks start, before any
/// of them can panic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// The composition that ran.
    pub kind: Kind,
    /// Participant index of the copied identity.
    pub copied: u32,
    /// The effective term length `t`.
    pub term_length: u64,
    /// The plan that ran: `Plan::new(input.plan, kind, term_length)`.
    pub plan: Plan,
    /// The first instance's highest certified view when the copy was triggered.
    pub copy_seen: u64,
    /// The first instance's highest certified view when the second instance was
    /// triggered; `copy_seen` when `plan.delay_terms == 0`.
    pub start_seen: u64,
    /// The copied blob names ([`CopyStats::blobs`]).
    pub blobs: Vec<Vec<u8>>,
    /// The copied bytes ([`CopyStats::bytes`]).
    pub bytes: u64,
    /// Retried source opens ([`CopyStats::open_retries`]).
    pub open_retries: u32,
    /// Reporters N1 read (the first instance and the three honest engines).
    pub engines_checked: u32,
    /// Whether the second instance started.
    pub second_started: bool,
    /// Entries of the first instance's reporter (the six vote and certificate
    /// maps) when the second instance started.
    pub first_entries_at_e8: usize,
    /// The same count when the end checks start.
    pub first_entries_at_end: usize,
    /// Views (ascending) in which the copied identity signed notarize votes for
    /// two different payloads, over all five reporters.
    pub two_notarize: Vec<u64>,
    /// Views (ascending) in which the copied identity signed finalize votes for
    /// two different payloads, over all five reporters.
    pub two_finalize: Vec<u64>,
    /// Views (ascending) in which the copied identity signed a nullify vote and a
    /// finalize vote, over all five reporters.
    pub nullify_and_finalize: Vec<u64>,
    /// The copy's votes, read from the voter journal of the copied partition
    /// right after the copy: notarize, nullify and finalize votes.
    pub copied_votes: [usize; 3],
    /// Views (ascending) in which a recorded vote of the copied identity
    /// conflicts with a vote the copy holds (N2 fires when it is not empty).
    pub copy_conflicts: Vec<u64>,
    /// Faults recorded against the copied identity by the three honest
    /// reporters, summed: `ConflictingNotarize`, `ConflictingFinalize`,
    /// `NullifyFinalize`.
    pub honest_evidence: [usize; 3],
    /// The highest finalized view over the three honest reporters, or 0.
    pub max_finalized: u64,
}

type Recording<P> = RecordingReporter<
    deterministic::Context,
    <P as simplex::Simplex>::Scheme,
    TwinsElector<P>,
    Sha256Digest,
>;

/// What the run records as it goes, for the [`Report`].
#[derive(Default)]
struct Progress {
    copy_seen: u64,
    start_seen: u64,
    stats: CopyStats,
    copied: JournaledVotes,
    engines_checked: u32,
    second_started: bool,
    first_entries_at_e8: usize,
}

/// The tasks of a storage-copy run that hold storage outside the honest engines:
/// the task of E2 to E8 and the running generation of each instance of the
/// copied identity.
#[derive(Default)]
struct Tasks {
    events: Option<Handle<()>>,
    first: Option<Handle<()>>,
    second: Option<Handle<()>>,
}

/// Aborts every task of `handles`, waits for each to end, and returns once the
/// storage of their descendants is released. A task that ends aborts its
/// descendants, which the executor destroys at their next poll, in the tick after
/// the one the task ended in. A handle can end earlier in the tick this task
/// resumes in, without this task waiting on it, so this task yields twice: it
/// resumes at least two ticks after the last handle ended, after every
/// descendant was destroyed.
async fn stop(handles: Vec<Handle<()>>) {
    for handle in &handles {
        handle.abort();
    }
    for handle in handles {
        let _ = handle.await;
    }
    reschedule().await;
    reschedule().await;
}

/// The storage-copy part of a Twins campaign run.
pub(crate) struct Setup<P: simplex::Simplex> {
    pub(crate) kind: Kind,
    pub(crate) plan: Plan,
    pub(crate) term_length: u64,
    pub(crate) plant: Option<Plant>,
    /// A scheme of the run's type, for the codec of the copied voter journal.
    journal_scheme: P::Scheme,
    copied: Option<(u32, PublicKeyOf<P>)>,
    first: Option<Recording<P>>,
    second: Option<Recording<P>>,
    first_engine: Option<(Box<dyn Instance>, Handle<()>)>,
    tasks: Arc<Mutex<Tasks>>,
    honest: Arc<Mutex<Vec<Recording<P>>>>,
    progress: Arc<Mutex<Progress>>,
    report: Arc<Mutex<Option<Report>>>,
}

impl<P: simplex::Simplex> Setup<P> {
    #[cfg(any(feature = "mocks", test))]
    fn new(kind: Kind, plan_byte: u8, term_length: u64, plant: Option<Plant>) -> Self {
        use commonware_consensus_fuzz_core::run_digest::RecordedRunner as _;
        // The scheme only supplies the journal's codec configuration. It is
        // made on a runtime of its own, so the run's random stream is untouched.
        let executor = deterministic::Runner::default();
        let journal_scheme = executor.start_recorded(|mut context| async move {
            P::setup(&mut context, b"storage_copy", N4F1C3.n)
                .1
                .swap_remove(0)
        });
        Self {
            kind,
            plan: Plan::new(plan_byte, kind, term_length),
            term_length,
            plant,
            journal_scheme,
            copied: None,
            first: None,
            second: None,
            first_engine: None,
            tasks: Arc::new(Mutex::new(Tasks::default())),
            honest: Arc::new(Mutex::new(Vec::new())),
            progress: Arc::new(Mutex::new(Progress::default())),
            report: Arc::new(Mutex::new(None)),
        }
    }

    /// E1: the first instance, already started as generation 0.
    pub(crate) fn first_started(
        &mut self,
        idx: usize,
        validator: PublicKeyOf<P>,
        recording: Recording<P>,
        instance: Box<dyn Instance>,
        handle: Handle<()>,
    ) {
        self.copied = Some((idx as u32, validator));
        self.first = Some(recording);
        self.first_engine = Some((instance, handle));
    }

    /// An honest engine's reporter, for N1 and the report.
    pub(crate) fn honest_started(&self, recording: Recording<P>) {
        self.honest.lock().push(recording);
    }

    /// E2 to E8, run by a task spawned on `context` once the second instance's
    /// channels exist.
    pub(crate) fn spawn_events(
        &mut self,
        context: deterministic::Context,
        recording: Recording<P>,
        second: Box<dyn Instance>,
        idx: usize,
    ) {
        self.second = Some(recording);
        let (first, first_handle) = self
            .first_engine
            .take()
            .expect("storage copy: the first instance starts first");
        let first_recording = self.first.clone().expect("first reporter");
        let kind = self.kind;
        let plan = self.plan;
        let plant = self.plant;
        let journal_scheme = self.journal_scheme.clone();
        let honest = self.honest.clone();
        let progress = self.progress.clone();
        let from = format!("twin_{idx}_primary");
        let to = format!("twin_{idx}_secondary");
        let tasks = self.tasks.clone();
        tasks.lock().first = Some(first_handle);
        let events = context.spawn(move |context| async move {
            let (mut first, mut second) = (first, second);
            let second_drains = second.drain();

            // E2, E3: stop generation 0 once it certified `copy_view`.
            let copy_seen =
                wait_certified::<P>(&context, first_recording.clone(), plan.copy_view).await;
            let handle = tasks.lock().first.take().expect("generation 0 runs");
            handle.abort();
            let _ = handle.await;
            wait_idle(&context, first.as_mut()).await;

            // E4, E5: copy, read the copy's votes, then generation 1 on the same
            // storage.
            let stats = copy_partition(&context, &from, &to).await;
            let copied =
                journaled_votes::<P>(context.child("copied_votes"), &journal_scheme, &to, 0).await;
            tasks.lock().first = Some(first.start(1));
            {
                let mut progress = progress.lock();
                progress.copy_seen = copy_seen;
                progress.start_seen = copy_seen;
                progress.stats = stats;
                progress.copied = copied;
            }

            // E6: wait for `start_view`; a stale restart stops the first instance.
            let mut first_drains = Vec::new();
            if plan.delay_terms > 0 {
                let start_seen =
                    wait_certified::<P>(&context, first_recording.clone(), plan.start_view).await;
                progress.lock().start_seen = start_seen;
                if kind == Kind::StaleRestart {
                    let handle = tasks.lock().first.take().expect("generation 1 runs");
                    handle.abort();
                    let _ = handle.await;
                    wait_idle(&context, first.as_mut()).await;
                    first_drains = first.drain();
                }
            }

            // E7: N1.
            let mut readers = vec![first_recording.clone()];
            readers.extend(honest.lock().iter().cloned());
            if plant == Some(Plant::EvidenceBeforeSecond) {
                let target = highest_index::<P>(&readers[1..]).expect("honest reporters");
                let inner = target.inner();
                let key = inner
                    .participants
                    .iter()
                    .next()
                    .expect("participant 0")
                    .clone();
                inner.faults.lock().entry(key).or_default();
            }
            progress.lock().engines_checked = readers.len() as u32;
            for reader in &readers {
                let faults = reader.inner().faults.lock();
                assert!(
                    faults.is_empty(),
                    "storage copy: evidence before the second instance: an engine holds \
                     evidence against {} identities",
                    faults.len()
                );
            }

            // E8: the second instance starts on the copy.
            for drain in second_drains {
                drain.abort();
                let _ = drain.await;
            }
            wait_idle(&context, second.as_mut()).await;
            {
                let mut progress = progress.lock();
                progress.first_entries_at_e8 = entries::<P>(&first_recording);
                progress.second_started = true;
            }
            tasks.lock().second = Some(second.start(0));
            let _keep = first_drains;
            futures::future::pending::<()>().await;
        });
        self.tasks.lock().events = Some(events);
    }

    /// Stops the task of E2 to E8 and the running generations of the copied
    /// identity, and returns once the storage they hold is released. Call it after
    /// [`Self::end`] and before an end-of-run check of the runtime's open blobs
    /// (`state_bounds::check_journal_open_blobs`): a copy, a read of the copy or the
    /// recovery of a starting generation can hold blobs that no voter journal
    /// counts yet.
    pub(crate) async fn quiesce(&self) {
        let handles = {
            let mut tasks = self.tasks.lock();
            [tasks.events.take(), tasks.first.take(), tasks.second.take()]
                .into_iter()
                .flatten()
                .collect()
        };
        stop(handles).await;
    }

    /// When the end checks start: applies [`Plant::ConflictInCopiedHistory`], fills
    /// the report, then runs N2. Returns the Byzantine set for the recorded vote
    /// check (empty under [`Plant::NoByzantineIdentity`]).
    pub(crate) fn end(&self, compromised: &HashSet<usize>) -> HashSet<usize> {
        let (copied, key) = self
            .copied
            .clone()
            .expect("storage copy: no copied identity");
        let first = self.first.clone().expect("first reporter");
        let honest = self.honest.lock().clone();
        let copied_history = self.progress.lock().copied.clone();
        if self.plant == Some(Plant::ConflictInCopiedHistory) {
            let inner = highest_index::<P>(&honest)
                .expect("honest reporters")
                .inner();
            let planted = Sha256::hash(&[b"plant"]);
            let lowest = [
                copied_history.notarizes.first().map(|(view, _)| (*view, 0)),
                copied_history.nullifies.first().map(|view| (*view, 1)),
                copied_history.finalizes.first().map(|(view, _)| (*view, 2)),
            ]
            .into_iter()
            .flatten()
            .min();
            match lowest {
                Some((view, 0)) => {
                    let mut notarizes = inner.notarizes.lock();
                    let by_digest = notarizes.entry(view).or_default();
                    by_digest.entry(planted).or_default().insert(key.clone());
                }
                Some((view, 1)) => {
                    let mut finalizes = inner.finalizes.lock();
                    let by_digest = finalizes.entry(view).or_default();
                    by_digest.entry(planted).or_default().insert(key.clone());
                }
                Some((view, _)) => {
                    inner
                        .nullifies
                        .lock()
                        .entry(view)
                        .or_default()
                        .insert(key.clone());
                }
                None => {}
            }
        }

        let mut all = vec![first.clone()];
        all.extend(self.second.clone());
        all.extend(honest.iter().cloned());
        let mut notarized: BTreeMap<u64, BTreeSet<Sha256Digest>> = BTreeMap::new();
        let mut finalized: BTreeMap<u64, BTreeSet<Sha256Digest>> = BTreeMap::new();
        let mut nullified: BTreeSet<u64> = BTreeSet::new();
        for recording in &all {
            let inner = recording.inner();
            for (view, by_digest) in inner.notarizes.lock().iter() {
                for (digest, signers) in by_digest {
                    if signers.contains(&key) {
                        notarized.entry(view.get()).or_default().insert(*digest);
                    }
                }
            }
            for (view, by_digest) in inner.finalizes.lock().iter() {
                for (digest, signers) in by_digest {
                    if signers.contains(&key) {
                        finalized.entry(view.get()).or_default().insert(*digest);
                    }
                }
            }
            for (view, signers) in inner.nullifies.lock().iter() {
                if signers.contains(&key) {
                    nullified.insert(view.get());
                }
            }
        }
        let two = |map: &BTreeMap<u64, BTreeSet<Sha256Digest>>| {
            map.iter()
                .filter(|(_, digests)| digests.len() > 1)
                .map(|(view, _)| *view)
                .collect::<Vec<_>>()
        };
        let two_notarize = two(&notarized);
        let two_finalize = two(&finalized);
        let nullify_and_finalize = nullified
            .iter()
            .filter(|view| finalized.contains_key(view))
            .copied()
            .collect::<Vec<_>>();

        // N2: conflicts of the recorded votes with the copy's votes.
        let mut copy_conflicts = BTreeSet::new();
        let other_payload =
            |map: &BTreeMap<u64, BTreeSet<Sha256Digest>>, view: View, payload: &Sha256Digest| {
                map.get(&view.get())
                    .is_some_and(|digests| digests.iter().any(|digest| digest != payload))
            };
        for (view, payload) in &copied_history.notarizes {
            if other_payload(&notarized, *view, payload) {
                copy_conflicts.insert(view.get());
            }
        }
        for (view, payload) in &copied_history.finalizes {
            if other_payload(&finalized, *view, payload) || nullified.contains(&view.get()) {
                copy_conflicts.insert(view.get());
            }
        }
        for view in &copied_history.nullifies {
            if finalized.contains_key(&view.get()) {
                copy_conflicts.insert(view.get());
            }
        }

        let mut honest_evidence = [0usize; 3];
        let mut max_finalized = 0u64;
        for recording in &honest {
            let inner = recording.inner();
            if let Some(by_view) = inner.faults.lock().get(&key) {
                for activity in by_view.values().flatten() {
                    match activity {
                        Activity::ConflictingNotarize(_) => honest_evidence[0] += 1,
                        Activity::ConflictingFinalize(_) => honest_evidence[1] += 1,
                        Activity::NullifyFinalize(_) => honest_evidence[2] += 1,
                        _ => {}
                    }
                }
            }
            if let Some(view) = inner.finalizations.lock().keys().map(|v| v.get()).max() {
                max_finalized = max_finalized.max(view);
            }
        }

        let report = {
            let progress = self.progress.lock();
            Report {
                kind: self.kind,
                copied,
                term_length: self.term_length,
                plan: self.plan,
                copy_seen: progress.copy_seen,
                start_seen: progress.start_seen,
                blobs: progress.stats.blobs.clone(),
                bytes: progress.stats.bytes,
                open_retries: progress.stats.open_retries,
                engines_checked: progress.engines_checked,
                second_started: progress.second_started,
                first_entries_at_e8: progress.first_entries_at_e8,
                first_entries_at_end: entries::<P>(&first),
                two_notarize,
                two_finalize,
                nullify_and_finalize,
                copied_votes: [
                    copied_history.notarizes.len(),
                    copied_history.nullifies.len(),
                    copied_history.finalizes.len(),
                ],
                copy_conflicts: copy_conflicts.into_iter().collect(),
                honest_evidence,
                max_finalized,
            }
        };
        let conflicts = report.copy_conflicts.clone();
        *self.report.lock() = Some(report);
        assert!(
            conflicts.is_empty(),
            "storage copy: conflicting votes in the copied history: views {conflicts:?} \
             conflict with votes the copy holds"
        );

        if self.plant == Some(Plant::NoByzantineIdentity) {
            HashSet::new()
        } else {
            compromised.clone()
        }
    }
}

/// The highest view for which `recording` holds a notarization, a nullification
/// or a finalization, or 0.
fn certified<P: simplex::Simplex>(recording: &Recording<P>) -> u64 {
    let inner = recording.inner();
    let notarized = inner.notarizations.lock().keys().map(|v| v.get()).max();
    let nullified = inner.nullifications.lock().keys().map(|v| v.get()).max();
    let finalized = inner.finalizations.lock().keys().map(|v| v.get()).max();
    notarized.max(nullified).max(finalized).unwrap_or(0)
}

/// Checks `certified` now and then every [`POLL`] until it reaches `target`.
/// Returns the value that reached it.
async fn wait_certified<P: simplex::Simplex>(
    context: &deterministic::Context,
    recording: Recording<P>,
    target: u64,
) -> u64 {
    loop {
        let view = certified::<P>(&recording);
        if view >= target {
            return view;
        }
        context.sleep(POLL).await;
    }
}

/// The sum of the lengths of the six vote and certificate maps of `recording`.
fn entries<P: simplex::Simplex>(recording: &Recording<P>) -> usize {
    let inner = recording.inner();
    inner.notarizes.lock().len()
        + inner.nullifies.lock().len()
        + inner.finalizes.lock().len()
        + inner.notarizations.lock().len()
        + inner.nullifications.lock().len()
        + inner.finalizations.lock().len()
}

/// The reporter with the highest participant index.
fn highest_index<P: simplex::Simplex>(recordings: &[Recording<P>]) -> Option<&Recording<P>> {
    recordings
        .iter()
        .max_by_key(|recording| recording.me().map(usize::from))
}

#[cfg(any(feature = "mocks", test))]
/// Runs one storage-copy run of method `M` with `plant` and returns its report.
///
/// The scheme is `SimplexCertificateMock`; the run is the TwinsCampaign run with
/// code coverage only. Panics when a check fails (the checks of the campaign
/// target, N1, N2, or a production panic).
pub fn run_planted<M: Method>(input: &FuzzInput, plant: Option<Plant>) -> Report {
    type P = commonware_consensus_fuzz_core::SimplexCertificateMock;
    let term_length = <P as simplex::Simplex>::effective_term_length(input.base.term_length).get();
    let setup = Setup::<P>::new(M::KIND, input.plan, term_length, plant);
    let report = setup.report.clone();
    let _ = run_twins_with_copy::<P>(
        input.base.clone(),
        TwinsRole::Campaign,
        false,
        false,
        false,
        None,
        None,
        Some(setup),
    );
    let report = report.lock().take();
    report.expect("storage copy: the run ended before the end checks")
}

#[cfg(any(feature = "mocks", test))]
/// [`run_planted`] with no plant.
pub fn run<M: Method>(input: &FuzzInput) -> Report {
    run_planted::<M>(input, None)
}

#[cfg(any(feature = "mocks", test))]
/// Fuzz entry of the storage-copy targets: runs [`run`].
///
/// On a panic it prints the input's `raw_bytes` and plan and resumes the panic.
/// When `CONSENSUS_FUZZ_LOG` is set, a run that returns prints one line
/// `storage_copy: {report:?}` to stderr.
pub fn fuzz<M: Method>(input: FuzzInput) {
    reject_override("storage_copy::fuzz");
    let result = panic::catch_unwind(panic::AssertUnwindSafe(|| run::<M>(&input)));
    match result {
        Ok(report) => {
            if std::env::var_os(FUZZ_LOG_ENV).is_some() {
                eprintln!("storage_copy: {report:?}");
            }
        }
        Err(payload) => {
            eprintln!(
                "Panicked with raw_bytes: {:?} plan: {}",
                input.base.raw_bytes, input.plan
            );
            panic::resume_unwind(payload);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::Signer as _;
    use commonware_runtime::Runner as _;

    /// A task that holds a blob open and one of its descendants that holds another,
    /// both forever: after [`stop`] both blobs open again.
    #[test]
    fn stopping_a_task_releases_the_blobs_of_its_descendants() {
        deterministic::Runner::default().start(|context| async move {
            let task = context.child("holder").spawn(|context| async move {
                let (parent, _) = context.open("held", b"parent").await.unwrap();
                let _child = context.child("child").spawn(|context| async move {
                    let (child, _) = context.open("held", b"child").await.unwrap();
                    futures::future::pending::<()>().await;
                    drop(child);
                });
                futures::future::pending::<()>().await;
                drop(parent);
            });
            context.sleep(Duration::from_millis(10)).await;
            for name in [b"parent".as_slice(), b"child"] {
                assert!(
                    matches!(
                        context.open("held", name).await,
                        Err(StorageError::BlobAlreadyOpen(..))
                    ),
                    "the task holds {name:?}"
                );
            }
            stop(vec![task]).await;
            for name in [b"parent".as_slice(), b"child"] {
                context
                    .open("held", name)
                    .await
                    .unwrap_or_else(|error| panic!("{name:?} still held: {error}"));
            }
        });
    }

    /// A task that is ready in the tick [`stop`] starts, then a task with a descendant
    /// that holds a blob forever: under every executor order, the blob opens again once
    /// [`stop`] returns.
    #[test]
    fn stopping_a_ready_task_and_a_holder_releases_the_descendant_blob() {
        for seed in 0..256 {
            deterministic::Runner::seeded(seed).start(|context| async move {
                let ready = context.child("ready").spawn(|_| async move {
                    loop {
                        reschedule().await;
                    }
                });
                let holder = context.child("holder").spawn(|context| async move {
                    let _child = context.child("child").spawn(|context| async move {
                        let (blob, _) = context.open("held", b"child").await.unwrap();
                        futures::future::pending::<()>().await;
                        drop(blob);
                    });
                    futures::future::pending::<()>().await;
                });
                context.sleep(Duration::from_millis(10)).await;
                stop(vec![ready, holder]).await;
                context
                    .open("held", b"child")
                    .await
                    .unwrap_or_else(|error| panic!("seed {seed}: the blob is still held: {error}"));
            });
        }
    }

    #[test]
    fn copy_partition_copies_every_blob() {
        deterministic::Runner::default().start(|context| async move {
            let big: Vec<u8> = (0..5_000u32).map(|i| (i % 251) as u8).collect();
            let blobs: [(u64, Vec<u8>); 3] = [(0, Vec::new()), (1, vec![0x5a]), (2, big)];
            for (name, data) in &blobs {
                let (blob, _) = context.open("src", &name.to_be_bytes()).await.unwrap();
                if !data.is_empty() {
                    blob.write_at(0, data.clone(), WriteOptions::default())
                        .await
                        .unwrap();
                }
                blob.sync().await.unwrap();
            }
            let stats = copy_partition(&context, "src", "dst").await;
            let names: BTreeSet<Vec<u8>> = stats.blobs.iter().cloned().collect();
            let expected: BTreeSet<Vec<u8>> = blobs
                .iter()
                .map(|(n, _)| n.to_be_bytes().to_vec())
                .collect();
            assert_eq!(names, expected);
            assert_eq!(stats.bytes, 5_001);
            assert_eq!(stats.open_retries, 0);
            for (name, data) in &blobs {
                let (blob, len) = context.open("dst", &name.to_be_bytes()).await.unwrap();
                assert_eq!(len, data.len() as u64);
                if len > 0 {
                    let read = blob
                        .read_at(0, len as usize, ReadOptions::default())
                        .await
                        .unwrap()
                        .coalesce();
                    assert_eq!(read.as_ref(), data.as_slice());
                }
            }
            let empty = copy_partition(&context, "never_written", "dst2").await;
            assert_eq!(empty, CopyStats::default());
        });
    }

    #[derive(Debug)]
    struct Numbers(std::collections::VecDeque<u8>);

    impl Receiver for Numbers {
        type Error = std::io::Error;
        type Name = commonware_cryptography::ed25519::PublicKey;

        async fn recv(&mut self) -> Result<Message<Self::Name>, Self::Error> {
            let next = self
                .0
                .pop_front()
                .ok_or_else(|| std::io::Error::other("closed"))?;
            let key = commonware_cryptography::ed25519::PrivateKey::from_seed(0).public_key();
            Ok((key, vec![next].into()))
        }

        fn capacity(&self) -> NonZeroUsize {
            NonZeroUsize::new(1).unwrap()
        }
    }

    #[test]
    fn lease_gives_the_receiver_back() {
        futures::executor::block_on(async {
            let slot: Slot<Numbers> = Arc::new(Mutex::new(Some(Numbers([1, 2, 3].into()))));
            let mut first = Leased::take(&slot);
            assert!(slot.lock().is_none());
            assert_eq!(first.recv().await.unwrap().1.as_ref(), [1]);
            drop(first);
            assert!(slot.lock().is_some());
            let mut second = Leased::take(&slot);
            assert_eq!(second.recv().await.unwrap().1.as_ref(), [2]);
            assert_eq!(second.recv().await.unwrap().1.as_ref(), [3]);
            let empty = panic::catch_unwind(panic::AssertUnwindSafe(|| Leased::take(&slot)));
            assert!(empty.is_err());
        });
    }

    /// The plan is the plan of the `StorageCopyExt` byte, byte 4, and the base
    /// the shared input of the other extensions, with the bytes after byte 4
    /// as its runtime tape: neither reads the other's bytes.
    #[test]
    fn plan_and_base_come_from_their_own_extensions() {
        let prefix = FramedInput::<catalog::StorageCopy>::PREFIX_LEN;
        assert_eq!(prefix, 5);
        let mut counts = [0u32; 32];
        for byte in 0..=255u8 {
            let mut bytes = [0u8; 5];
            bytes[4] = byte;
            counts[usize::from(decode(&bytes).plan)] += 1;
        }
        assert!(counts.iter().all(|count| *count == 8), "{counts:?}");
        let empty = decode(&[]);
        assert_eq!(empty.plan, 0);
        assert!(empty.base.raw_bytes.is_empty() && empty.base.runtime_tape().is_empty());
        for len in [1usize, 4, 5, 12, 13, 40] {
            let bytes: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            let framed = FramedInput::<catalog::StorageCopy>::decode(&bytes);
            let input = decode(&bytes);
            assert_eq!(input.plan, framed.extensions.2.plan);
            let expected = framed.into_fuzz_input();
            assert_eq!(format!("{:?}", input.base), format!("{expected:?}"));
            if len >= prefix + 8 {
                assert_eq!(input.base.runtime_tape(), &bytes[prefix..]);
                // A new plan byte keeps the base, and new base bytes keep the plan.
                let mut plan = bytes.clone();
                plan[4] ^= 0x15;
                assert_eq!(format!("{:?}", decode(&plan).base), format!("{expected:?}"));
                let mut base = bytes.clone();
                base[..4].iter_mut().for_each(|b| *b ^= 0xff);
                assert_eq!(decode(&base).plan, input.plan);
            } else {
                assert_eq!(input.base.runtime_tape().len(), 8);
            }
        }
    }

    #[test]
    fn plan_formulas() {
        for kind in [Kind::Twin, Kind::StaleRestart] {
            for plan in 0..=PLAN_MAX {
                for t in 1..=5u64 {
                    let got = Plan::new(plan, kind, t);
                    let p = u64::from(plan);
                    let before_terms = COPY_VIEWS[(p % 8) as usize].div_ceil(t);
                    let delay_terms = match kind {
                        Kind::Twin => p / 8,
                        Kind::StaleRestart => 1 + p / 8,
                    };
                    assert_eq!(got.before_terms, before_terms);
                    assert_eq!(got.delay_terms, delay_terms);
                    assert_eq!(got.copy_view, before_terms * t);
                    assert_eq!(got.start_view, (before_terms + delay_terms) * t);
                }
            }
        }
    }

    #[test]
    fn scenario_rounds() {
        let generated = twins::Scenario::new(vec![RoundScenario::new(1, 0b0011, 0b1100); 2]);
        for kind in [Kind::Twin, Kind::StaleRestart] {
            for plan in [0u8, 9, 31] {
                for t in [1u64, 3] {
                    let plan = Plan::new(plan, kind, t);
                    let prefix = (plan.before_terms + plan.delay_terms) as usize;
                    let got = scenario(kind, &plan, 4, &generated);
                    let rounds = got.rounds();
                    let expected = match kind {
                        Kind::Twin => prefix + 2,
                        Kind::StaleRestart => prefix,
                    };
                    assert_eq!(rounds.len(), expected);
                    for (r, round) in rounds.iter().enumerate() {
                        let want = if r < prefix {
                            match kind {
                                Kind::Twin => RoundScenario::new(r % 4, 0b1111, 0),
                                Kind::StaleRestart => RoundScenario::new(r % 4, 0b1111, 0b1111),
                            }
                        } else {
                            RoundScenario::new(1, 0b0011, 0b1100)
                        };
                        assert_eq!(*round, want);
                    }
                }
            }
        }
    }

    fn decode(bytes: &[u8]) -> FuzzInput {
        FuzzInput::arbitrary(&mut Unstructured::new(bytes)).expect("decodes")
    }

    /// The input of plan `plan` whose other extensions and tape decode from
    /// `bytes`.
    fn planned(plan: u8, bytes: &[u8]) -> FuzzInput {
        let mut framed = FramedInput::<catalog::StorageCopy>::decode(bytes);
        framed.extensions.2.plan = plan;
        FuzzInput::from_framed(framed)
    }

    fn panic_message(payload: Box<dyn std::any::Any + Send>) -> String {
        payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_string()))
            .unwrap_or_default()
    }

    #[test]
    fn a_planted_conflict_with_the_copy_fires() {
        let mut inputs = vec![planned(20, &[0xf4, 0xf4, 0x6c, 0xf9])];
        inputs.extend([0u8, 8, 31].map(|plan| planned(plan, &[0, 0, 0])));
        for input in &inputs {
            for kind in [Kind::Twin, Kind::StaleRestart] {
                let clean = match kind {
                    Kind::Twin => run::<Twin>(input),
                    Kind::StaleRestart => run::<StaleRestart>(input),
                };
                assert!(clean.copied_votes.iter().sum::<usize>() > 0, "{clean:?}");
                let planted = panic::catch_unwind(|| match kind {
                    Kind::Twin => run_planted::<Twin>(input, Some(Plant::ConflictInCopiedHistory)),
                    Kind::StaleRestart => {
                        run_planted::<StaleRestart>(input, Some(Plant::ConflictInCopiedHistory))
                    }
                });
                let message = panic_message(planted.expect_err("N2 must fire"));
                assert!(
                    message.starts_with("storage copy: conflicting votes in the copied history"),
                    "{kind:?} plan {}: {message}",
                    input.plan
                );
            }
        }
    }

    /// The framed storage copy extension selects every plan value and no
    /// other.
    #[test]
    fn the_storage_copy_extension_selects_every_plan() {
        use commonware_consensus_fuzz_core::extensions::STORAGE_COPY_PLANS;

        assert_eq!(u16::from(STORAGE_COPY_PLANS), u16::from(PLAN_MAX) + 1);
    }
}
