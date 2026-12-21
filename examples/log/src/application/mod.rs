//! This crate contains all logic typically implemented by an application developer.
//! This includes things like how to produce/verify blocks and how to identify which
//! participants are active at a given view.

use commonware_cryptography::Hasher;
use std::num::NonZeroUsize;

mod actor;
pub use actor::Application;
mod ingress;
mod reporter;

pub type Scheme = commonware_consensus::simplex::scheme::ed25519::Scheme<
    commonware_cryptography::ed25519::PublicKey,
>;

/// Genesis message to use during initialization.
const GENESIS: &[u8] = b"commonware is neat";

/// Returns the initial payload for the single consensus epoch.
pub fn genesis<H: Hasher>() -> H::Digest {
    // Use the hash of the genesis message as the initial payload.
    //
    // Since this example does not verify that proposed messages link to a
    // parent, this only seeds the consensus floor.
    H::hash(&[GENESIS])
}

/// Configuration for the application.
pub struct Config {
    /// Signing scheme for this network.
    pub scheme: Scheme,

    /// Number of messages from consensus to hold in our backlog
    /// before blocking.
    pub mailbox_size: NonZeroUsize,
}
