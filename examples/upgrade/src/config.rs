//! The upgrade plan and shared parameters. The post-quantum suite uses ML-DSA-65 for
//! signatures and ML-KEM-768 for key exchange.
//!
//! ```text
//!   Plan::era(epoch) --> engine's certificate scheme
//!                    --> Epochs::name --> marshal's schedule
//!                    --> Plan::peer_sets --> Identity::suite for each registered era
//! ```

use commonware_consensus::{
    simplex::scheme::{self, either::Side},
    types::{Epoch, FixedEpocher},
};
use commonware_cryptography_ml_dsa::{self as ml_dsa, MlDsa65};
use commonware_cryptography_ml_kem::MlKem768;
use commonware_runtime::Quota;
use commonware_utils::{NZU16, NZU32, NZU64, NZUsize};
use std::{
    num::{NonZeroU16, NonZeroU64, NonZeroUsize},
    time::Duration,
};

/// ML-DSA key for authenticating handshakes and signing consensus votes.
pub type MlDsaPrivateKey = ml_dsa::PrivateKey<MlDsa65>;

/// Public key of an [MlDsaPrivateKey].
pub type MlDsaPublicKey = ml_dsa::PublicKey<MlDsa65>;

/// ML-DSA certificate scheme over participants named by `P`.
pub type MlDsaScheme<P> = scheme::ml_dsa::Scheme<P, MlDsa65>;

/// KEM of the post-quantum handshake.
pub type Kem = MlKem768;

/// [Kem] instance the post-quantum handshake runs.
pub const KEM: Kem = MlKem768;

/// Namespace of every message this example signs.
pub const NAMESPACE: &[u8] = b"_COMMONWARE_EXAMPLES_UPGRADE";

/// Suffix appended to [NAMESPACE] for handshakes.
pub const P2P_SUFFIX: &[u8] = b"_P2P";

/// Channel that carries the votes of every epoch.
pub const VOTE_CHANNEL: u64 = 0;

/// Channel that carries the certificates of every epoch.
pub const CERTIFICATE_CHANNEL: u64 = 1;

/// Channel that consensus fetches missing certificates on.
pub const RESOLVER_CHANNEL: u64 = 2;

/// Channel that marshal fetches missing blocks and finalizations on.
pub const BACKFILL_CHANNEL: u64 = 3;

/// Channel that proposed blocks are broadcast on.
pub const BROADCAST_CHANNEL: u64 = 4;

/// Messages per second one peer may send on one channel.
pub const MESSAGE_RATE: Quota = Quota::per_second(NZU32!(128));

/// Capacity of every actor mailbox.
pub const MAILBOX_SIZE: NonZeroUsize = NZUsize!(128);

/// Number of peer sets a node tracks. Each epoch from `A` on registers one set, so a node
/// evicts the classical set of epoch `A-1` when it enters `A + TRACKED_PEER_SETS - 1`.
pub(crate) const TRACKED_PEER_SETS: NonZeroUsize = NZUsize!(4);

/// Size of a page in the storage page cache.
pub const PAGE_SIZE: NonZeroU16 = NZU16!(1024);

/// Number of pages the storage page cache holds.
pub const PAGE_CACHE_SIZE: NonZeroUsize = NZUsize!(16);

/// Size of the buffers that journals read and write through.
pub const IO_BUFFER_SIZE: NonZeroUsize = NZUsize!(2048);

/// Finalized blocks and certificates per archive section.
pub const ITEMS_PER_SECTION: NonZeroU64 = NZU64!(16);

/// Clock drift a handshake tolerates.
pub const SYNCHRONY_BOUND: Duration = Duration::from_secs(5);

/// Age after which a handshake message is rejected.
pub const MAX_HANDSHAKE_AGE: Duration = Duration::from_secs(10);

/// Cryptography of one side of the upgrade.
///
/// ```text
///                   Classical                     PostQuantum
///   handshake       SAKE V0, X25519, Ed25519      SAKE V2, ML-KEM-768, ML-DSA-65
///   records         CUPS V0                       CUPS V1
///   certificates    BLS12-381 multisig            ML-DSA-65
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Era {
    /// Cryptography that a quantum computer can break.
    Classical,
    /// Cryptography designed to resist a quantum computer.
    PostQuantum,
}

impl Era {
    /// Returns the side of [Scheme](crate::types::Scheme) that holds the certificates of this era.
    pub const fn side(self) -> Side {
        match self {
            Self::Classical => Side::Left,
            Self::PostQuantum => Side::Right,
        }
    }
}

/// When the network changes its cryptography. Every node must hold the same plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    /// Number of heights in an epoch. It must exceed one.
    pub epoch_length: NonZeroU64,

    /// First epoch of [Era::PostQuantum].
    pub upgrade_epoch: Epoch,
}

impl Plan {
    /// Returns the epocher that maps each height to its epoch.
    pub const fn epocher(&self) -> FixedEpocher {
        FixedEpocher::new(self.epoch_length)
    }

    /// Returns the era `epoch` belongs to.
    pub const fn era(&self, epoch: Epoch) -> Era {
        if epoch.get() < self.upgrade_epoch.get() {
            Era::Classical
        } else {
            Era::PostQuantum
        }
    }

    /// Returns the peer sets a node registers when it enters `epoch`, as the id of each set
    /// and the era of the suites it names, in the order to register them.
    ///
    /// Lookup dials with the newest suite. A disconnected peer can reconnect with any tracked
    /// suite. Before the upgrade each epoch registers the post-quantum suites first:
    ///
    /// ```text
    ///   epoch e     set 2e          set 2e + 1     dials under
    ///   e <  A      post-quantum    classical      classical
    ///   e >= A      post-quantum    -              post-quantum
    /// ```
    ///
    /// A node registers the two sets of an epoch one at a time, so a dial that starts between
    /// them in a classical epoch runs under the post-quantum suite.
    ///
    /// A node that is behind the upgrade cannot tell that the network moved on. The nodes ahead
    /// of it dial it under the post-quantum suite, and it accepts that suite in every epoch. A
    /// node accepts the classical suite until it evicts the sets of the last classical epoch.
    /// Registering the post-quantum suite only from the upgrade on would strand such a node, as
    /// the [lookup](commonware_p2p::authenticated::lookup) documentation describes.
    pub fn peer_sets(&self, epoch: Epoch) -> Vec<(u64, Era)> {
        let first = epoch
            .get()
            .checked_mul(2)
            .expect("peer set id must fit in u64");
        let mut sets = vec![(first, Era::PostQuantum)];
        if matches!(self.era(epoch), Era::Classical) {
            sets.push((first + 1, Era::Classical));
        }
        sets
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAN: Plan = Plan {
        epoch_length: NZU64!(10),
        upgrade_epoch: Epoch::new(2),
    };

    /// Checks that the era and the certificate side change at the upgrade epoch and not before.
    #[test]
    fn era_changes_at_the_upgrade_epoch() {
        for (epoch, era, side) in [
            (0, Era::Classical, Side::Left),
            (1, Era::Classical, Side::Left),
            (2, Era::PostQuantum, Side::Right),
            (9, Era::PostQuantum, Side::Right),
        ] {
            assert_eq!(PLAN.era(Epoch::new(epoch)), era);
            assert_eq!(PLAN.era(Epoch::new(epoch)).side(), side);
        }
    }

    /// Checks that peer set ids increase from one epoch to the next, that the first set of every
    /// epoch is post-quantum, and that the newest set of an epoch names the suites of its era.
    #[test]
    fn peer_sets_increase_and_end_on_the_era() {
        let mut last = None;
        for epoch in (0..5).map(Epoch::new) {
            let sets = PLAN.peer_sets(epoch);
            for (id, _) in &sets {
                assert!(last < Some(*id));
                last = Some(*id);
            }
            assert_eq!(sets[0].1, Era::PostQuantum);
            assert_eq!(sets.last().unwrap().1, PLAN.era(epoch));
        }
    }
}
