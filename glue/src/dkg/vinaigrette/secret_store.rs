//! Application-owned secret storage for Vinaigrette distributed key shares across epochs.

use commonware_consensus::types::Epoch;
use commonware_cryptography::vinaigrette::{
    FileKeyStore, Params, PersistedKeyState, distributed::DistributedKeyShare,
};
use commonware_utils::sync::Mutex;
use std::{
    collections::BTreeMap,
    fs,
    future::Future,
    marker::PhantomData,
    path::{Path, PathBuf},
    sync::Arc,
};

/// Durable secret store for Vinaigrette epoch key shares and pending reshare outputs.
///
/// Mirrors [`crate::dkg::SecretStore`]: writes must be durable before resolving so a node
/// restarting across an epoch boundary never loses an active signing share or fails to promote
/// a pending reshared key state once the epoch's final block finalizes.
pub trait SecretStore: Send + Sync + 'static {
    /// Classic UOV parameter set stored in this secret store.
    type Params: Params;

    /// Persists this node's active [`DistributedKeyShare`] for `epoch`.
    fn put_active_share(
        &mut self,
        epoch: Epoch,
        share: DistributedKeyShare<Self::Params>,
    ) -> impl Future<Output = ()> + Send;

    /// Loads this node's active [`DistributedKeyShare`] for `epoch`, if present.
    fn get_active_share(
        &mut self,
        epoch: Epoch,
    ) -> impl Future<Output = Option<DistributedKeyShare<Self::Params>>> + Send;

    /// Persists a candidate reshared [`DistributedKeyShare`] for `epoch` keyed by the
    /// ceremony's `dealer_mask`, prior to final-block agreement.
    fn put_pending_share(
        &mut self,
        epoch: Epoch,
        dealer_mask: Vec<u8>,
        share: DistributedKeyShare<Self::Params>,
    ) -> impl Future<Output = ()> + Send;

    /// Loads a pending reshared [`DistributedKeyShare`] for `(epoch, dealer_mask)`, if present.
    fn get_pending_share(
        &mut self,
        epoch: Epoch,
        dealer_mask: &[u8],
    ) -> impl Future<Output = Option<DistributedKeyShare<Self::Params>>> + Send;

    /// Prunes active and pending shares for epochs strictly older than `min_epoch`.
    fn prune(&mut self, min_epoch: Epoch) -> impl Future<Output = ()> + Send;
}

struct InMemoryState<P: Params> {
    active: BTreeMap<Epoch, DistributedKeyShare<P>>,
    pending: BTreeMap<(Epoch, Vec<u8>), DistributedKeyShare<P>>,
}

/// In-memory [`SecretStore`] suitable for deterministic simulations and tests.
#[derive(Clone)]
pub struct InMemorySecretStore<P: Params> {
    inner: Arc<Mutex<InMemoryState<P>>>,
}

impl<P: Params> Default for InMemorySecretStore<P> {
    fn default() -> Self {
        Self::new()
    }
}

impl<P: Params> InMemorySecretStore<P> {
    /// Creates an empty in-memory secret store.
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(InMemoryState {
                active: BTreeMap::new(),
                pending: BTreeMap::new(),
            })),
        }
    }

    /// Seeds an active key share for `epoch` (e.g., after genesis DKG).
    pub fn seed_active(&self, epoch: Epoch, share: DistributedKeyShare<P>) {
        self.inner.lock().active.insert(epoch, share);
    }

    /// Inspects the active key share stored for `epoch`.
    pub fn active(&self, epoch: Epoch) -> Option<DistributedKeyShare<P>> {
        self.inner.lock().active.get(&epoch).cloned()
    }
}

impl<P: Params> SecretStore for InMemorySecretStore<P> {
    type Params = P;
    async fn put_active_share(&mut self, epoch: Epoch, share: DistributedKeyShare<P>) {
        self.inner.lock().active.insert(epoch, share);
    }

    async fn get_active_share(&mut self, epoch: Epoch) -> Option<DistributedKeyShare<P>> {
        self.inner.lock().active.get(&epoch).cloned()
    }

    async fn put_pending_share(
        &mut self,
        epoch: Epoch,
        dealer_mask: Vec<u8>,
        share: DistributedKeyShare<P>,
    ) {
        self.inner
            .lock()
            .pending
            .insert((epoch, dealer_mask), share);
    }

    async fn get_pending_share(
        &mut self,
        epoch: Epoch,
        dealer_mask: &[u8],
    ) -> Option<DistributedKeyShare<P>> {
        self.inner
            .lock()
            .pending
            .get(&(epoch, dealer_mask.to_vec()))
            .cloned()
    }

    async fn prune(&mut self, min_epoch: Epoch) {
        let mut guard = self.inner.lock();
        guard.active.retain(|&e, _| e >= min_epoch);
        guard.pending.retain(|(e, _), _| *e >= min_epoch);
    }
}

/// Native-OS filesystem-backed crash-safe [`SecretStore`] using per-epoch [`FileKeyStore`] files
/// (BLAKE3-checksummed atomic write + rename + parent-dir fsync + `0o600` permissions).
///
/// Performs synchronous OS filesystem I/O (only invoked at low-frequency epoch boundaries and
/// reshare completions). For deterministic runtime simulations and storage-fault testing, use
/// [`InMemorySecretStore`] or a custom `commonware_runtime::Storage`-backed implementation.
#[derive(Clone, Debug)]
pub struct FileSecretStore<P: Params> {
    dir: PathBuf,
    _marker: PhantomData<P>,
}

impl<P: Params> FileSecretStore<P> {
    /// Opens or creates a directory-backed secret store at `dir`.
    pub fn open(dir: impl AsRef<Path>) -> std::io::Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;
        Ok(Self {
            dir,
            _marker: PhantomData,
        })
    }

    fn active_path(&self, epoch: Epoch) -> PathBuf {
        self.dir.join(format!("active_epoch_{}.key", epoch.get()))
    }

    fn pending_path(&self, epoch: Epoch, dealer_mask: &[u8]) -> PathBuf {
        let mut hex = String::with_capacity(dealer_mask.len() * 2);
        for b in dealer_mask {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        self.dir
            .join(format!("pending_epoch_{}_{hex}.key", epoch.get()))
    }

    fn save_at(path: &Path, epoch: Epoch, share: DistributedKeyShare<P>) {
        let store = FileKeyStore::<P>::new(path);
        let state = PersistedKeyState {
            epoch: epoch.get(),
            next_session_id: 0,
            key_share: share,
        };
        store
            .save(&state)
            .expect("durable FileSecretStore write must succeed");
    }

    fn load_at(path: &Path, expected_epoch: Epoch) -> Option<DistributedKeyShare<P>> {
        let store = FileKeyStore::<P>::new(path);
        match store.load() {
            Ok(Some(state)) if state.epoch == expected_epoch.get() => Some(state.key_share),
            Ok(_) => None,
            Err(err) => panic!(
                "corrupted FileSecretStore record at {}: {err}",
                path.display()
            ),
        }
    }
}

impl<P: Params> SecretStore for FileSecretStore<P> {
    type Params = P;
    async fn put_active_share(&mut self, epoch: Epoch, share: DistributedKeyShare<P>) {
        let path = self.active_path(epoch);
        Self::save_at(&path, epoch, share);
    }

    async fn get_active_share(&mut self, epoch: Epoch) -> Option<DistributedKeyShare<P>> {
        let path = self.active_path(epoch);
        Self::load_at(&path, epoch)
    }

    async fn put_pending_share(
        &mut self,
        epoch: Epoch,
        dealer_mask: Vec<u8>,
        share: DistributedKeyShare<P>,
    ) {
        let path = self.pending_path(epoch, &dealer_mask);
        Self::save_at(&path, epoch, share);
    }

    async fn get_pending_share(
        &mut self,
        epoch: Epoch,
        dealer_mask: &[u8],
    ) -> Option<DistributedKeyShare<P>> {
        let path = self.pending_path(epoch, dealer_mask);
        Self::load_at(&path, epoch)
    }

    async fn prune(&mut self, min_epoch: Epoch) {
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            let parsed = name
                .strip_prefix("active_epoch_")
                .and_then(|s| s.strip_suffix(".key"))
                .and_then(|s| s.parse::<u64>().ok())
                .or_else(|| {
                    name.strip_prefix("pending_epoch_")
                        .and_then(|s| s.split('_').next())
                        .and_then(|s| s.parse::<u64>().ok())
                });
            if let Some(ep) = parsed
                && ep < min_epoch.get()
            {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
}
