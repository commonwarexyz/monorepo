use crate::stateful::{
    Application, ExecutionError, Finality, Input, Proposed,
    db::{DatabaseSet, InitError, ManagedDb, Merkleized, Reader, Single, Unmerkleized, Writer},
};
use commonware_codec::{Buf, EncodeSize, Error as CodecError, Read, ReadExt as _, Write};
use commonware_consensus::{
    Block as ConsensusBlock, CertifiableBlock, Handoff, Heightable,
    simplex::{
        marshal::{ancestry::Ancestry, standard::Standard},
        mocks::scheme as scheme_mocks,
        types::Context as SimplexContext,
    },
    types::{Epoch, Height, View},
};
use commonware_cryptography::{
    Digest as _, Digested, Digestible, Signer as _, ed25519, sha256::Digest as Sha256Digest,
};
use commonware_runtime::{BufMut, Error as RuntimeError, Handle};
use commonware_utils::{channel::oneshot, sync::Mutex};
use futures::task::AtomicWaker;
use std::{
    cell::RefCell,
    convert::Infallible,
    future::poll_fn,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::Poll,
};

pub(crate) type TestDatabases = Single<TestDb>;
pub(crate) type TestScheme = scheme_mocks::Scheme<ed25519::PublicKey>;
pub(crate) type TestVariant = Standard<TestBlock>;

#[derive(Clone, Copy)]
pub(crate) struct TestUnmerkleized;

#[derive(Clone, Copy)]
pub(crate) struct TestMerkleized;

impl Unmerkleized for TestUnmerkleized {
    type Merkleized = TestMerkleized;
    type Error = Infallible;

    async fn merkleize(self) -> Result<Self::Merkleized, Self::Error> {
        Ok(TestMerkleized)
    }
}

impl Merkleized for TestMerkleized {
    type Digest = Sha256Digest;
    type Unmerkleized = TestUnmerkleized;

    fn root(&self) -> Self::Digest {
        Sha256Digest::from([0; 32])
    }

    fn new_batch(&self) -> Self::Unmerkleized {
        TestUnmerkleized
    }
}

/// Completes one parked flush when released by the test.
pub(crate) type FlushRelease = oneshot::Sender<Result<(), RuntimeError>>;

/// Signals that pruning has started, then blocks it until the test releases it.
struct PruneGate {
    started: oneshot::Sender<()>,
    release: oneshot::Receiver<()>,
}

/// Signals that a gated [`TestDb`] call has started, then blocks it until the test releases it.
struct CallGate {
    started: oneshot::Sender<()>,
    release: oneshot::Receiver<()>,
}

impl CallGate {
    /// Installs a gate in `slot`, returning its entry signal and release sender.
    fn install(
        slot: &'static std::thread::LocalKey<RefCell<Option<Self>>>,
    ) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (started, started_rx) = oneshot::channel();
        let (release, release_rx) = oneshot::channel();
        slot.with(|gate| {
            assert!(
                gate.borrow_mut()
                    .replace(Self {
                        started,
                        release: release_rx,
                    })
                    .is_none(),
                "gate already installed",
            );
        });
        (started_rx, release)
    }

    /// Parks on the gate in `slot`, if one is installed, consuming it.
    async fn pass(slot: &'static std::thread::LocalKey<RefCell<Option<Self>>>) {
        if let Some(mut gate) = slot.with(|gate| gate.borrow_mut().take()) {
            gate.started.send(()).expect("test must await the gate");
            let _ = (&mut gate.release).await;
        }
    }
}

thread_local! {
    /// Single-use gate consumed by the next [`TestDb`] snapshot capture. Parks an actor's
    /// startup publish between database recovery and mailbox polling.
    static SNAPSHOT_GATE: RefCell<Option<CallGate>> = const { RefCell::new(None) };
    /// Single-use gate consumed by the next [`TestDb`] batch creation over applied state.
    static NEW_BATCH_GATE: RefCell<Option<CallGate>> = const { RefCell::new(None) };
}

/// Shared observer for a gated [`TestDb`]: parked flush releases, applied batches, and recorded
/// prune targets. The waiters below resolve once the database reports the matching progress.
/// They share one wakeup registration, so only one task may await them at a time.
#[derive(Clone, Default)]
pub(crate) struct FlushControl {
    pub(crate) flushes: Arc<Mutex<Vec<FlushRelease>>>,
    pub(crate) pruned: Arc<Mutex<Vec<u64>>>,
    pub(crate) applied: Arc<AtomicUsize>,
    prune_gate: Arc<Mutex<Option<PruneGate>>>,
    progress: Arc<AtomicWaker>,
}

impl FlushControl {
    /// Waits for the next flush the database starts and returns its release.
    pub(crate) async fn next_flush(&self) -> FlushRelease {
        self.wait_for(|| {
            let mut flushes = self.flushes.lock();
            (!flushes.is_empty()).then(|| flushes.remove(0))
        })
        .await
    }

    /// Waits until the database has applied at least `count` batches.
    pub(crate) async fn applied_at_least(&self, count: usize) {
        self.wait_for(|| (self.applied.load(Ordering::Relaxed) >= count).then_some(()))
            .await
    }

    /// Waits until the database has recorded at least `count` prunes.
    pub(crate) async fn pruned_at_least(&self, count: usize) {
        self.wait_for(|| (self.pruned.lock().len() >= count).then_some(()))
            .await
    }

    /// Resolves once `ready` returns a value, re-checking after each database operation.
    async fn wait_for<T>(&self, ready: impl Fn() -> Option<T>) -> T {
        poll_fn(|cx| {
            // Registering before checking guarantees a wake for progress made in between.
            self.progress.register(cx.waker());
            ready().map_or(Poll::Pending, Poll::Ready)
        })
        .await
    }

    /// Gates the next prune. The receiver reports entry, and sending on the
    /// returned sender lets pruning continue. Only one gate may be active.
    pub(crate) fn gate_prune(&self) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (started, started_rx) = oneshot::channel();
        let (release, release_rx) = oneshot::channel();
        assert!(
            self.prune_gate
                .lock()
                .replace(PruneGate {
                    started,
                    release: release_rx,
                })
                .is_none(),
            "prune gate already installed",
        );
        (started_rx, release)
    }
}

#[derive(Default)]
pub(crate) struct TestDb {
    sync: Mutex<Option<Handle<()>>>,
    control: Option<FlushControl>,
    /// Batches applied so far.
    applied: u64,
    /// Target of the latest prune, if any.
    pruned: Option<u64>,
}

impl TestDb {
    pub(crate) fn with_sync(handle: Handle<()>) -> Self {
        Self {
            sync: Mutex::new(Some(handle)),
            control: None,
            applied: 0,
            pruned: None,
        }
    }

    pub(crate) fn gated(control: FlushControl) -> Self {
        Self {
            sync: Mutex::new(None),
            control: Some(control),
            applied: 0,
            pruned: None,
        }
    }

    /// Gates the next snapshot capture on this thread. The receiver reports entry, and
    /// sending on the returned sender lets the capture continue.
    pub(crate) fn gate_next_snapshot() -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        CallGate::install(&SNAPSHOT_GATE)
    }

    /// Gates the next batch created over applied state on this thread, like
    /// [`Self::gate_next_snapshot`].
    pub(crate) fn gate_next_new_batch() -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        CallGate::install(&NEW_BATCH_GATE)
    }
}

impl<E: Send> ManagedDb<E> for TestDb {
    type Unmerkleized = TestUnmerkleized;
    type Merkleized = TestMerkleized;
    type Error = Infallible;
    type Config = ();
    type SyncTarget = u64;
    /// The batches applied and the latest prune target at capture.
    type Snapshot = (u64, Option<u64>);

    async fn snapshot(self) -> Result<(Self, Self::Snapshot), Self::Error> {
        CallGate::pass(&SNAPSHOT_GATE).await;
        let snapshot = (self.applied, self.pruned);
        Ok((self, snapshot))
    }

    fn initial_sync_target() -> Self::SyncTarget {
        unreachable!("TestDb is constructed directly in tests")
    }

    async fn init(
        _context: E,
        _config: Self::Config,
        _expected: Option<Self::SyncTarget>,
    ) -> Result<Self, InitError<Self::Error, Self::SyncTarget>> {
        Ok(Self::default())
    }

    async fn new_batch(_reader: Reader<Self>) -> Self::Unmerkleized {
        CallGate::pass(&NEW_BATCH_GATE).await;
        TestUnmerkleized
    }

    fn matches_sync_target(_batch: &Self::Merkleized, _target: &Self::SyncTarget) -> bool {
        true
    }

    async fn apply(mut self, _batch: Self::Merkleized) -> Result<Self, Self::Error> {
        self.applied += 1;
        if let Some(control) = &self.control {
            control.applied.fetch_add(1, Ordering::Relaxed);
            control.progress.wake();
        }
        Ok(self)
    }

    async fn finalize(self) -> Result<(Self, Handle<()>), Self::Error> {
        if let Some(control) = &self.control {
            let (release, released) = oneshot::channel();
            control.flushes.lock().push(release);
            control.progress.wake();
            return Ok((self, Handle::from_receiver(released)));
        }
        let handle = self
            .sync
            .lock()
            .take()
            .unwrap_or_else(|| Handle::ready(Ok(())));
        Ok((self, handle))
    }

    async fn prune(mut self, target: &Self::SyncTarget) -> Result<Self, Self::Error> {
        if let Some(control) = &self.control {
            let gate = control.prune_gate.lock().take();
            if let Some(mut gate) = gate {
                gate.started.send(()).expect("test must await prune");
                let _ = (&mut gate.release).await;
            }
            control.pruned.lock().push(*target);
            control.progress.wake();
        }
        self.pruned = Some(*target);
        Ok(self)
    }

    fn sync_target(&self) -> Self::SyncTarget {
        0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TestBlock {
    context: SimplexContext<Sha256Digest, ed25519::PublicKey>,
    height: Height,
    digest: Sha256Digest,
}

impl TestBlock {
    pub(crate) fn new(height: u64, digest_byte: u8) -> Self {
        Self {
            context: SimplexContext {
                round: commonware_consensus::types::Round::new(Epoch::zero(), View::new(height)),
                leader: ed25519::PrivateKey::from_seed(0).public_key(),
                parent: (View::zero(), Sha256Digest::EMPTY),
            },
            height: Height::new(height),
            digest: Sha256Digest::from([digest_byte; 32]),
        }
    }

    pub(crate) fn child(parent: &Self, digest_byte: u8) -> Self {
        let height = parent.height.next();
        Self {
            context: SimplexContext {
                round: commonware_consensus::types::Round::new(
                    Epoch::zero(),
                    View::new(height.get()),
                ),
                leader: ed25519::PrivateKey::from_seed(0).public_key(),
                parent: (parent.context.round.view(), parent.digest),
            },
            height,
            digest: Sha256Digest::from([digest_byte; 32]),
        }
    }

    pub(crate) fn with_view(mut self, view: u64) -> Self {
        self.context.round =
            commonware_consensus::types::Round::new(self.context.round.epoch(), View::new(view));
        self
    }
}

impl Write for TestBlock {
    fn write(&self, buf: &mut impl BufMut) {
        self.context.write(buf);
        buf.put_u64(self.height.get());
        buf.put_slice(self.digest.as_ref());
    }
}

impl EncodeSize for TestBlock {
    fn encode_size(&self) -> usize {
        self.context.encode_size() + 8 + 32
    }
}

impl Read for TestBlock {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        let context = SimplexContext::read(buf)?;
        let height = Height::new(buf.get_u64());
        let mut digest = [0u8; 32];
        buf.copy_to_slice(&mut digest);
        Ok(Self {
            context,
            height,
            digest: Sha256Digest::from(digest),
        })
    }
}

impl Digestible for TestBlock {
    type Digest = Sha256Digest;

    fn digest(&self) -> Self::Digest {
        self.digest
    }
}

impl Heightable for TestBlock {
    fn height(&self) -> Height {
        self.height
    }
}

impl ConsensusBlock for TestBlock {
    fn parent(&self) -> Self::Digest {
        self.context.parent.1
    }
}

impl CertifiableBlock for TestBlock {
    type Context = SimplexContext<Sha256Digest, ed25519::PublicKey>;

    fn context(&self) -> Self::Context {
        self.context.clone()
    }
}

#[derive(Clone)]
pub(crate) struct TestApp {
    finalization_hooks: Option<Arc<AtomicUsize>>,
    handoff: Handoff<()>,
    proposal: Option<TestBlock>,
}

impl Default for TestApp {
    fn default() -> Self {
        Self {
            finalization_hooks: None,
            handoff: Handoff::Wait,
            proposal: None,
        }
    }
}

impl TestApp {
    pub(crate) fn observe_finalization() -> (Self, Arc<AtomicUsize>) {
        let hooks: Arc<AtomicUsize> = Arc::default();
        (
            Self {
                finalization_hooks: Some(hooks.clone()),
                ..Self::default()
            },
            hooks,
        )
    }

    pub(crate) fn with_handoff(handoff: Handoff<()>) -> Self {
        Self {
            handoff,
            ..Self::default()
        }
    }

    /// Makes `propose` build `proposal` instead of declining.
    pub(crate) fn with_proposal(mut self, proposal: TestBlock) -> Self {
        self.proposal = Some(proposal);
        self
    }
}

impl<E: Send + Sync> Application<E> for TestApp {
    type Verifier = TestScheme;
    type Context = SimplexContext<Sha256Digest, ed25519::PublicKey>;
    type Block = TestBlock;
    type Databases = TestDatabases;
    type Captured = ();
    type Provider = ();
    type Input = ();

    fn sync_targets(block: &Self::Block) -> <Self::Databases as DatabaseSet<E>>::SyncTargets {
        block.height().get()
    }

    async fn genesis(&mut self) -> Self::Block {
        TestBlock::new(0, 0)
    }

    async fn prepare(
        &mut self,
        context: (E, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        batches: <Self::Databases as DatabaseSet<E>>::Unmerkleized,
        input: Input<Self::Input, Self::Provider>,
    ) -> Result<Handoff<Proposed<Self, E>>, ExecutionError> {
        let decision = self.handoff;
        if decision.is_wait() {
            return Ok(Handoff::Wait);
        }
        Ok(self
            .propose(context, ancestry, batches, input)
            .await?
            .map_or(Handoff::Wait, |proposed| decision.map(|()| proposed)))
    }

    async fn propose(
        &mut self,
        _context: (E, Self::Context),
        _ancestry: impl Ancestry<Self::Block>,
        _batches: <Self::Databases as DatabaseSet<E>>::Unmerkleized,
        _input: Input<Self::Input, Self::Provider>,
    ) -> Result<Option<Proposed<Self, E>>, ExecutionError> {
        Ok(self.proposal.clone().map(|block| Proposed {
            block,
            merkleized: TestMerkleized,
        }))
    }

    /// Rejects every candidate and produces state for every finalized block.
    async fn process(
        &mut self,
        _context: (E, Self::Context),
        _ancestry: impl Ancestry<Self::Block>,
        _batches: <Self::Databases as DatabaseSet<E>>::Unmerkleized,
        finality: Finality,
    ) -> Result<Option<<Self::Databases as DatabaseSet<E>>::Merkleized>, ExecutionError> {
        Ok(match finality {
            Finality::Candidate => None,
            Finality::Finalized => Some(TestMerkleized),
        })
    }

    async fn capture(
        &mut self,
        _context: (E, Self::Context),
        _block: &Self::Block,
        _batches: &<Self::Databases as DatabaseSet<E>>::Merkleized,
        _readers: <Self::Databases as DatabaseSet<E>>::Readers,
    ) {
        if let Some(hooks) = &self.finalization_hooks {
            hooks.fetch_add(1, Ordering::SeqCst);
        }
    }

    async fn finalized(
        &mut self,
        _context: (E, Self::Context),
        _block: &Self::Block,
        _captured: Self::Captured,
        _readers: <Self::Databases as DatabaseSet<E>>::Readers,
    ) {
        if let Some(hooks) = &self.finalization_hooks {
            hooks.fetch_add(1, Ordering::SeqCst);
        }
    }
}

pub(crate) fn test_databases() -> TestDatabases {
    Single::from(TestDb::default())
}

/// Applies `batch` through the cell.
pub(crate) async fn apply_batch<E, D: ManagedDb<E>>(
    writer: Writer<D>,
    batch: D::Merkleized,
) -> Writer<D> {
    let (writer, ()) = writer
        .mutate(|db| async move {
            let db = D::apply(db, batch)
                .await
                .unwrap_or_else(|err| panic!("apply failed: {err:?}"));
            (db, ())
        })
        .await;
    writer
}

/// Applies `batch` through the cell and waits until it is durable.
pub(crate) async fn apply_durably<E, D: ManagedDb<E>>(
    writer: Writer<D>,
    batch: D::Merkleized,
) -> Writer<D> {
    let (writer, sync) = writer
        .mutate(|db| async move {
            let db = D::apply(db, batch)
                .await
                .unwrap_or_else(|err| panic!("apply failed: {err:?}"));
            D::finalize(db)
                .await
                .unwrap_or_else(|err| panic!("finalize failed: {err:?}"))
        })
        .await;
    sync.await.expect("database sync failed");
    writer
}

/// Pairs a test block with its digest.
pub(crate) fn digested<B: Digestible>(block: B) -> Digested<B> {
    let digest = block.digest();
    Digested::precomputed(block, digest)
}

pub(crate) fn anchor(height: u64, digest_byte: u8) -> crate::stateful::db::Anchor<Sha256Digest> {
    crate::stateful::db::Anchor {
        height: Height::new(height),
        round: commonware_consensus::types::Round::new(Epoch::zero(), View::new(height)),
        digest: Sha256Digest::from([digest_byte; 32]),
    }
}
