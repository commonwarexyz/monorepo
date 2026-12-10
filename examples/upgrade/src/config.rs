//! The upgrade plan and shared parameters.
//!
//! Post-quantum eras use ML-KEM-768 for key exchange and either ML-DSA-65 or FN-DSA-512 for
//! handshake authentication and consensus certificates.
//!
//! ```text
//!   Plan::era(epoch, parent) --> engine's certificate scheme
//!                            --> Epochs::name --> marshal's schedule
//!                            --> Plan::peer_sets --> Identity::suite for each registered era
//! ```

use crate::types::Digest;
pub use crate::types::{Dissemination, Era};
use commonware_consensus::{
    simplex::scheme,
    types::{Epoch, FixedEpocher},
};
use commonware_cryptography::{Hasher as _, Sha256};
use commonware_cryptography_fn_dsa::{self as fn_dsa, FnDsa512};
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

/// FN-DSA key for authenticating handshakes and signing consensus votes.
pub type FnDsaPrivateKey = fn_dsa::PrivateKey<FnDsa512>;

/// Public key of a [FnDsaPrivateKey].
pub type FnDsaPublicKey = fn_dsa::PublicKey<FnDsa512>;

/// FN-DSA certificate scheme over participants named by `P`.
pub type FnDsaScheme<P> = scheme::fn_dsa::Scheme<P, FnDsa512>;

/// KEM of the post-quantum handshakes.
pub type Kem = MlKem768;

/// [Kem] instance the post-quantum handshakes run.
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

/// Channel that standard marshal fetches missing blocks and finalizations on.
pub const BACKFILL_CHANNEL: u64 = 3;

/// Channel that standard marshal broadcasts proposed blocks on.
pub const BROADCAST_CHANNEL: u64 = 4;

/// Channel that coding marshal fetches missing blocks and finalizations on.
pub const CODING_BACKFILL_CHANNEL: u64 = 5;

/// Channel that coding marshal disperses and gossips erasure-coded shards on.
pub const SHARDS_CHANNEL: u64 = 6;

/// Messages per second one peer may send on one channel.
pub const MESSAGE_RATE: Quota = Quota::per_second(NZU32!(128));

/// Capacity of every actor mailbox.
pub const MAILBOX_SIZE: NonZeroUsize = NZUsize!(128);

/// Number of peer sets a node tracks in fixed upgrade mode.
///
/// Each epoch from `A` on registers one set, so a node evicts the classical set of epoch `A-1`
/// when it enters `A + TRACKED_PEER_SETS - 1`.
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

/// How the network chooses the [Era] of each epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Run [Era::Classical] before `upgrade_epoch`, then [Era::MlDsa] from `upgrade_epoch` on.
    Fixed {
        /// First epoch of [Era::MlDsa].
        upgrade_epoch: Epoch,
    },
    /// Choose [Era::Classical], [Era::MlDsa], or [Era::FnDsa] dynamically at each epoch boundary
    /// from the finalized boundary block digest.
    Random,
}

/// When and how the network changes its cryptography. Every node must hold the same plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    /// Number of heights in an epoch. It must exceed one.
    pub epoch_length: NonZeroU64,

    /// Selection rule for each epoch's era.
    pub mode: Mode,
}

impl Plan {
    /// Returns a fixed-upgrade plan that switches from [Era::Classical] + [Dissemination::Standard]
    /// to [Era::MlDsa] + [Dissemination::Coding] at `upgrade_epoch`.
    ///
    /// # Panics
    ///
    /// Panics if `upgrade_epoch` is zero.
    pub const fn fixed(epoch_length: NonZeroU64, upgrade_epoch: Epoch) -> Self {
        assert!(!upgrade_epoch.is_zero(), "upgrade_epoch must be non-zero");
        Self {
            epoch_length,
            mode: Mode::Fixed { upgrade_epoch },
        }
    }

    /// Returns a dynamic plan that picks the next era at each epoch boundary from the finalized
    /// boundary block digest.
    pub const fn random(epoch_length: NonZeroU64) -> Self {
        Self {
            epoch_length,
            mode: Mode::Random,
        }
    }

    /// Returns the epocher that maps each height to its epoch.
    pub const fn epocher(&self) -> FixedEpocher {
        FixedEpocher::new(self.epoch_length)
    }

    /// Returns the number of peer sets each node tracks under this plan.
    ///
    /// Random mode registers all `Era::ALL.len()` eras per epoch with the active era last. Up to
    /// `2 * (Era::ALL.len() - 1)` consecutive sets can therefore omit an era between epochs, so
    /// retaining `2 * Era::ALL.len() - 1` sets keeps every era accepted across any boundary.
    pub(crate) const fn tracked_peer_sets(&self) -> NonZeroUsize {
        match self.mode {
            Mode::Fixed { .. } => TRACKED_PEER_SETS,
            Mode::Random => NonZeroUsize::new(2 * Era::ALL.len() - 1).expect("at least one era"),
        }
    }

    /// Returns the era `epoch` belongs to, given the digest of its boundary parent block.
    pub fn era(&self, epoch: Epoch, parent: Digest) -> Era {
        match self.mode {
            Mode::Fixed { upgrade_epoch } => {
                if epoch.get() < upgrade_epoch.get() {
                    Era::Classical
                } else {
                    Era::MlDsa
                }
            }
            Mode::Random => {
                if epoch.is_zero() {
                    return Era::Classical;
                }
                let digest = Sha256::hash(&[parent.as_ref(), &epoch.get().to_be_bytes()]);
                Era::ALL[usize::from(digest.as_ref()[0]) % Era::ALL.len()]
            }
        }
    }

    /// Returns the marshal dissemination mode `epoch` runs under, given the digest of its
    /// boundary parent block.
    pub fn dissemination(&self, epoch: Epoch, parent: Digest) -> Dissemination {
        match self.mode {
            Mode::Fixed { upgrade_epoch } => {
                if epoch.get() < upgrade_epoch.get() {
                    Dissemination::Standard
                } else {
                    Dissemination::Coding
                }
            }
            Mode::Random => {
                if epoch.is_zero() {
                    return Dissemination::Standard;
                }
                let digest = Sha256::hash(&[parent.as_ref(), &epoch.get().to_be_bytes()]);
                Dissemination::ALL[usize::from(digest.as_ref()[1]) % Dissemination::ALL.len()]
            }
        }
    }

    /// Returns the peer sets a node registers when it enters `epoch` in `era`, as the id of each
    /// set and the era of the suites it names, in the order to register them.
    ///
    /// Lookup dials with the newest suite. A disconnected peer can reconnect with any tracked
    /// suite:
    ///
    /// ```text
    ///   Fixed mode:
    ///     e <  A   set 2e: MlDsa      set 2e + 1: Classical   dials Classical
    ///     e >= A   set 2e: MlDsa      -                       dials MlDsa (evicts Classical at A+3)
    ///
    ///   Random mode:
    ///     any e    set 3e: other1     set 3e + 1: other2      set 3e + 2: era   dials era
    /// ```
    pub fn peer_sets(&self, epoch: Epoch, era: Era) -> Vec<(u64, Era)> {
        match self.mode {
            Mode::Fixed { .. } => {
                let first = epoch
                    .get()
                    .checked_mul(2)
                    .expect("peer set id must fit in u64");
                let mut sets = vec![(first, Era::MlDsa)];
                if era == Era::Classical {
                    sets.push((first + 1, Era::Classical));
                }
                sets
            }
            Mode::Random => {
                let count = Era::ALL.len() as u64;
                let first = epoch
                    .get()
                    .checked_mul(count)
                    .expect("peer set id must fit in u64");
                first
                    .checked_add(count - 1)
                    .expect("peer set id must fit in u64");
                let mut sets = Vec::with_capacity(Era::ALL.len());
                let mut id = first;
                for candidate in Era::ALL {
                    if candidate != era {
                        sets.push((id, candidate));
                        id += 1;
                    }
                }
                sets.push((id, era));
                sets
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Block;
    use commonware_cryptography::Digestible as _;

    const FIXED: Plan = Plan::fixed(NZU64!(10), Epoch::new(2));
    const RANDOM: Plan = Plan::random(NZU64!(10));

    /// Checks that fixed mode switches from Classical to MlDsa at the upgrade epoch.
    #[test]
    fn era_changes_at_the_upgrade_epoch() {
        let genesis = Block::genesis().digest();
        for (epoch, era, dissemination) in [
            (0, Era::Classical, Dissemination::Standard),
            (1, Era::Classical, Dissemination::Standard),
            (2, Era::MlDsa, Dissemination::Coding),
            (9, Era::MlDsa, Dissemination::Coding),
        ] {
            assert_eq!(FIXED.era(Epoch::new(epoch), genesis), era);
            assert_eq!(
                FIXED.dissemination(Epoch::new(epoch), genesis),
                dissemination
            );
        }
    }

    /// Checks that peer set ids increase from one epoch to the next and end on the active era.
    #[test]
    fn peer_sets_increase_and_end_on_the_era() {
        let genesis = Block::genesis().digest();
        let mut last = None;
        for epoch in (0..5).map(Epoch::new) {
            let era = FIXED.era(epoch, genesis);
            let sets = FIXED.peer_sets(epoch, era);
            for (id, _) in &sets {
                assert!(last < Some(*id));
                last = Some(*id);
            }
            assert_eq!(sets[0].1, Era::MlDsa);
            assert_eq!(sets.last().unwrap().1, era);
        }

        let mut last = None;
        for (i, era) in [Era::Classical, Era::FnDsa, Era::MlDsa, Era::Classical]
            .into_iter()
            .enumerate()
        {
            let sets = RANDOM.peer_sets(Epoch::new(i as u64), era);
            assert_eq!(sets.len(), Era::ALL.len());
            for (id, _) in &sets {
                assert!(last < Some(*id));
                last = Some(*id);
            }
            assert_eq!(sets.last().unwrap().1, era);
        }
    }
}
