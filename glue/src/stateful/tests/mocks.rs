use crate::stateful::{
    Application, ExecutionError, Finality, Input, Proposed,
    db::{
        Closed, DatabaseSet, InitError, ManagedDb, Merkleized, Reader, Single, Unmerkleized, Writer,
    },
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
use commonware_parallel::{Sequential, Strategy};
use commonware_runtime::{BufMut, Error as RuntimeError, Handle};
use commonware_utils::{channel::oneshot, sync::Mutex};
use futures::task::AtomicWaker;
use std::{
    cell::RefCell,
    convert::Infallible,
    future::{Future, poll_fn},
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
                "only one gate must be installed at a time",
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

/// A database call that can be interrupted before returning to Stateful.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DbCall {
    Init,
    Sync,
    Apply,
    Snapshot,
    Finalize,
    Prune,
}

thread_local! {
    static DB_FAULT: RefCell<Option<(DbCall, RuntimeError)>> = const { RefCell::new(None) };

    /// Single-use gate consumed as the next batch enters the database.
    static APPLY_GATE: RefCell<Option<CallGate>> = const { RefCell::new(None) };

    /// Pause the next [`TestDb`] snapshot, including the startup publication before mailbox
    /// polling.
    static SNAPSHOT_GATE: RefCell<Option<CallGate>> = const { RefCell::new(None) };

    /// Single-use gate consumed by the next [`TestDb`] batch creation over applied state.
    static NEW_BATCH_GATE: RefCell<Option<CallGate>> = const { RefCell::new(None) };
}

/// Tracks flushes, applied batches, prunes and floor prefetches in a gated [`TestDb`].
/// The waiters share one wakeup registration, so only one task may wait at a time.
#[derive(Clone, Default)]
pub(crate) struct FlushControl {
    pub(crate) flushes: Arc<Mutex<Vec<FlushRelease>>>,
    pub(crate) pruned: Arc<Mutex<Vec<u64>>>,
    pub(crate) applied: Arc<AtomicUsize>,
    pub(crate) prefetched: Arc<AtomicUsize>,
    pub(crate) prefetch: Arc<Mutex<Option<Handle<()>>>>,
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

    /// Waits until at least `count` floor prefetches of the database have run.
    pub(crate) async fn prefetched_at_least(&self, count: usize) {
        self.wait_for(|| (self.prefetched.load(Ordering::Relaxed) >= count).then_some(()))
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
}

#[derive(Default)]
pub(crate) struct TestDb {
    sync: Mutex<Option<Handle<()>>>,
    control: Option<FlushControl>,
    /// Height of the last block applied to this database.
    pub(crate) applied: u64,
    /// Target of the latest prune, if any.
    pruned: Option<u64>,
}

impl TestDb {
    pub(crate) fn fail_next(call: DbCall, error: RuntimeError) {
        DB_FAULT.with(|fault| assert!(fault.replace(Some((call, error))).is_none()));
    }

    pub(crate) fn check(call: DbCall) -> Result<(), RuntimeError> {
        match DB_FAULT.with(|fault| fault.borrow_mut().take_if(|(next, _)| *next == call)) {
            Some((_, error)) => Err(error),
            None => Ok(()),
        }
    }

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

    pub(crate) fn gate_next_apply() -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        CallGate::install(&APPLY_GATE)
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
    type Error = RuntimeError;
    type Config = ();
    type SyncTarget = u64;

    /// The applied height and the latest prune target at capture.
    type Snapshot = (u64, Option<u64>);

    async fn snapshot(self) -> Result<(Self, Self::Snapshot), Self::Error> {
        Self::check(DbCall::Snapshot)?;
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
        Self::check(DbCall::Init).map_err(InitError::Database)?;
        Ok(Self::default())
    }

    async fn new_batch(_reader: Reader<Self>) -> Result<Self::Unmerkleized, Closed> {
        CallGate::pass(&NEW_BATCH_GATE).await;
        Ok(TestUnmerkleized)
    }

    fn matches_sync_target(_batch: &Self::Merkleized, _target: &Self::SyncTarget) -> bool {
        true
    }

    async fn apply(mut self, _batch: Self::Merkleized) -> Result<Self, Self::Error> {
        Self::check(DbCall::Apply)?;
        CallGate::pass(&APPLY_GATE).await;
        self.applied += 1;
        if let Some(control) = &self.control {
            control.applied.fetch_add(1, Ordering::Relaxed);
            control.progress.wake();
        }
        Ok(self)
    }

    async fn finalize(self) -> Result<(Self, Self::Snapshot, Handle<()>), Self::Error> {
        Self::check(DbCall::Finalize)?;
        let (db, snapshot) = <Self as ManagedDb<E>>::snapshot(self).await?;
        let handle = if let Some(control) = &db.control {
            let (release, released) = oneshot::channel();
            control.flushes.lock().push(release);
            control.progress.wake();
            Handle::from_receiver(released)
        } else {
            db.sync
                .lock()
                .take()
                .unwrap_or_else(|| Handle::ready(Ok(())))
        };
        Ok((db, snapshot, handle))
    }

    async fn prune(mut self, target: &Self::SyncTarget) -> Result<Self, Self::Error> {
        Self::check(DbCall::Prune)?;
        if let Some(control) = &self.control {
            control.pruned.lock().push(*target);
            control.progress.wake();
        }
        self.pruned = Some(*target);
        Ok(self)
    }

    fn sync_target(&self) -> Self::SyncTarget {
        self.applied
    }

    fn prefetch_floor(
        &self,
        _batch: &Self::Merkleized,
    ) -> impl Future<Output = Result<(), RuntimeError>> + Send + 'static {
        let control = self.control.clone();
        async move {
            if let Some(control) = control {
                control.prefetched.fetch_add(1, Ordering::Relaxed);
                control.progress.wake();
                let read = control.prefetch.lock().take();
                if let Some(read) = read {
                    return read.await;
                }
            }
            Ok(())
        }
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

/// Run the hook only when the clone that called `propose` is dropped.
#[derive(Clone, Default)]
struct BuildCleanup {
    hook: Option<Arc<dyn Fn() + Send + Sync>>,
    called: bool,
}

impl Drop for BuildCleanup {
    fn drop(&mut self) {
        if self.called
            && let Some(hook) = &self.hook
        {
            hook();
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AppCall {
    Propose,
    Process,
    Capture,
    Finalized,
}

type ExecutionHook = Arc<dyn Fn() -> Result<(), ExecutionError> + Send + Sync>;

#[derive(Clone)]
pub(crate) struct TestApp {
    cleanup: BuildCleanup,
    finalization_hooks: Option<Arc<AtomicUsize>>,
    handoff: Handoff<()>,
    proposal: Option<TestBlock>,
    hook: Option<(AppCall, ExecutionHook)>,
}

impl Default for TestApp {
    fn default() -> Self {
        Self {
            cleanup: BuildCleanup::default(),
            finalization_hooks: None,
            handoff: Handoff::Wait,
            proposal: None,
            hook: None,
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

    /// Holds cleanup after the application call has returned.
    pub(crate) fn with_build_cleanup(mut self, hook: impl Fn() + Send + Sync + 'static) -> Self {
        self.cleanup.hook = Some(Arc::new(hook));
        self
    }

    /// Runs the hook in the poll that returns the selected application result.
    pub(crate) fn with_hook(
        mut self,
        call: AppCall,
        hook: impl Fn() -> Result<(), ExecutionError> + Send + Sync + 'static,
    ) -> Self {
        self.hook = Some((call, Arc::new(hook)));
        self
    }

    fn check(&self, call: AppCall) -> Result<(), ExecutionError> {
        if let Some((target, hook)) = &self.hook
            && *target == call
        {
            hook()?;
        }
        Ok(())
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
        self.cleanup.called = true;
        self.check(AppCall::Propose)?;
        Ok(self.proposal.clone().map(|block| Proposed {
            block,
            merkleized: TestMerkleized,
        }))
    }

    /// On success, reject candidates and produce state for finalized blocks.
    async fn process(
        &mut self,
        _context: (E, Self::Context),
        _ancestry: impl Ancestry<Self::Block>,
        _batches: <Self::Databases as DatabaseSet<E>>::Unmerkleized,
        finality: Finality,
    ) -> Result<Option<<Self::Databases as DatabaseSet<E>>::Merkleized>, ExecutionError> {
        self.check(AppCall::Process)?;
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
    ) -> Result<Self::Captured, ExecutionError> {
        self.check(AppCall::Capture)?;
        if let Some(hooks) = &self.finalization_hooks {
            hooks.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    }

    async fn finalized(
        &mut self,
        _context: (E, Self::Context),
        _block: &Self::Block,
        _captured: Self::Captured,
        _readers: <Self::Databases as DatabaseSet<E>>::Readers,
    ) -> Result<(), ExecutionError> {
        self.check(AppCall::Finalized)?;
        if let Some(hooks) = &self.finalization_hooks {
            hooks.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    }
}

/// Runs a future supplied by the test inside the next digest job.
#[derive(Clone)]
pub(crate) struct GatedStrategy {
    gate: Arc<Mutex<Option<futures::future::BoxFuture<'static, ()>>>>,
}

impl std::fmt::Debug for GatedStrategy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("GatedStrategy")
    }
}

impl GatedStrategy {
    pub(crate) fn new(gate: impl Future<Output = ()> + Send + 'static) -> Self {
        Self {
            gate: Arc::new(Mutex::new(Some(Box::pin(gate)))),
        }
    }
}

impl Strategy for GatedStrategy {
    fn spawn<F, T>(&self, _len: usize, f: F) -> impl Future<Output = T> + Send + 'static + use<F, T>
    where
        F: FnOnce(Self) -> T + Send + 'static,
        T: Send + 'static,
    {
        let gate = self.gate.lock().take();
        let strategy = self.clone();
        async move {
            if let Some(gate) = gate {
                gate.await;
            }
            f(strategy)
        }
    }

    fn try_spawn<F, R, E>(
        &self,
        len: usize,
        f: F,
    ) -> impl Future<Output = Result<R, E>> + Send + 'static + use<F, R, E>
    where
        F: FnOnce(Self) -> Result<R, E> + Send + 'static,
        R: Send + 'static,
        E: Send + 'static,
    {
        self.spawn(len, f)
    }

    fn fork(&self) -> Self {
        self.clone()
    }

    fn run<R, SEQ, PAR>(&self, len: usize, serial: SEQ, parallel: PAR) -> R
    where
        R: Send,
        SEQ: FnOnce() -> R + Send,
        PAR: FnOnce() -> R + Send,
    {
        Sequential.run(len, serial, parallel)
    }

    fn try_run<R, E, SEQ, PAR>(&self, len: usize, serial: SEQ, parallel: PAR) -> Result<R, E>
    where
        R: Send,
        E: Send,
        SEQ: FnOnce() -> Result<R, E> + Send,
        PAR: FnOnce() -> Result<R, E> + Send,
    {
        Sequential.try_run(len, serial, parallel)
    }

    fn fold_init<I, INIT, T, R, ID, F, RD>(
        &self,
        iter: I,
        init: INIT,
        identity: ID,
        fold_op: F,
        reduce_op: RD,
    ) -> R
    where
        I: IntoIterator<Item: Send>,
        INIT: Fn() -> T + Send + Sync,
        T: Send,
        R: Send,
        ID: Fn() -> R + Send + Sync,
        F: Fn(R, &mut T, I::Item) -> R + Send + Sync,
        RD: Fn(R, R) -> R + Send + Sync,
    {
        Sequential.fold_init(iter, init, identity, fold_op, reduce_op)
    }

    fn try_fold<I, R, E, ID, F, RD>(
        &self,
        iter: I,
        identity: ID,
        fold_op: F,
        reduce_op: RD,
    ) -> Result<R, E>
    where
        I: IntoIterator<Item: Send>,
        R: Send,
        E: Send,
        ID: Fn() -> R + Send + Sync,
        F: Fn(R, I::Item) -> Result<R, E> + Send + Sync,
        RD: Fn(R, R) -> R + Send + Sync,
    {
        Sequential.try_fold(iter, identity, fold_op, reduce_op)
    }

    fn join<A, B, RA, RB>(&self, a: A, b: B) -> (RA, RB)
    where
        A: FnOnce() -> RA + Send,
        B: FnOnce() -> RB + Send,
        RA: Send,
        RB: Send,
    {
        Sequential.join(a, b)
    }

    fn sort_by<T, F>(&self, items: &mut [T], compare: F)
    where
        T: Send,
        F: Fn(&T, &T) -> std::cmp::Ordering + Send + Sync,
    {
        Sequential.sort_by(items, compare)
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
    let (writer, ()) = writer.mutate(|db| D::apply(db, batch)).await.unwrap();
    writer
}

/// Applies `batch` through the cell and waits until it is durable.
pub(crate) async fn apply_durably<E, D: ManagedDb<E>>(
    writer: Writer<D>,
    batch: D::Merkleized,
) -> Writer<D> {
    let (writer, (_, sync)) = writer
        .mutate(|db| async move {
            let db = D::apply(db, batch).await?;
            D::finalize(db).await
        })
        .await
        .unwrap();
    sync.await.expect("database sync must succeed");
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
