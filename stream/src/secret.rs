use commonware_cryptography::transcript::{Hasher, Summary, Transcript};
use rand_core::CryptoRng;

/// A confirmed handshake transcript. Its suite fixes the hasher for all subsequent derivations.
///
/// A [handshake](crate::Handshake) converts its [Transcript] into a [Secret] after verifying
/// the peer's confirmation. The summary and any derived randomness must stay secret.
///
/// A move copies a pointer. Dropping a [Secret] or a stream from [Self::noise] wipes its state.
pub struct Secret(Box<dyn State>);

impl<H: Hasher> From<Transcript<H>> for Secret {
    fn from(transcript: Transcript<H>) -> Self {
        Self(Box::new(transcript))
    }
}

impl Secret {
    /// Returns the commitment to the shared transcript.
    ///
    /// The caller owns the copy and must wipe it, for example with
    /// [WipeOnDrop](commonware_cryptography::secret::WipeOnDrop).
    pub fn summarize(&self) -> Summary {
        self.0.summarize()
    }

    /// Forks the transcript under `label` and commits one packet to the fork.
    pub fn fork_and_commit(mut self, label: &'static [u8], packet: &[u8]) -> Self {
        self.0.fork_and_commit(label, packet);
        self
    }

    /// Derives a deterministic stream of secret bytes under `label`.
    pub fn noise(&self, label: &'static [u8]) -> impl CryptoRng + Send + Sync + use<> {
        self.0.noise(label)
    }
}

/// Keeps the concrete hasher inside the transcript when suites share one handshake.
trait State: Send + Sync {
    fn summarize(&self) -> Summary;
    fn fork_and_commit(&mut self, label: &'static [u8], packet: &[u8]);
    fn noise(&self, label: &'static [u8]) -> Box<dyn CryptoRng + Send + Sync>;
}

impl<H: Hasher> State for Transcript<H> {
    fn summarize(&self) -> Summary {
        self.summarize()
    }

    fn fork_and_commit(&mut self, label: &'static [u8], packet: &[u8]) {
        *self = Self::fork(self, label);
        self.commit(packet);
    }

    fn noise(&self, label: &'static [u8]) -> Box<dyn CryptoRng + Send + Sync> {
        Box::new(self.noise(label))
    }
}
