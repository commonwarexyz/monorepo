//! The upgrade plan and shared parameters.
//!
//! Both post-quantum eras use ML-KEM-768 for key exchange. ML-DSA-65 and then FN-DSA-512
//! authenticate handshakes and sign consensus certificates.
//!
//! ```text
//!   Plan::era(epoch) --> engine's certificate scheme
//!                    --> Epochs::name --> marshal's schedule
//!                    --> Plan::peer_sets --> Identity::suite for each registered era
//! ```

pub use crate::types::{Dissemination, Era};
use commonware_consensus::{
    simplex::scheme,
    types::{Epoch, FixedEpocher},
};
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

/// Number of peer sets a node tracks.
///
/// A set is evicted once this many newer sets are tracked. Epochs before `B` register two sets
/// each and epochs from `B` on register one ([Plan::peer_sets]). A node accepts an era's suite
/// until it evicts the last set that names it:
///
/// ```text
///   last set    id       evicted on entering                A = 2, B = 6
///   Classical   2A - 1   A+7 if B >= A+8, else 2A-B+15      13
///   MlDsa       2B - 1   B+15                               21
/// ```
///
/// This is the grace period in which a node two eras behind can still connect. The README states
/// who reaches whom.
pub(crate) const TRACKED_PEER_SETS: NonZeroUsize = NZUsize!(16);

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

/// When the network changes its cryptography. Every node must hold the same plan.
///
/// ```text
///   epochs      0 .. A-1     A .. B-1     B ..
///   era         Classical    MlDsa        FnDsa
///   marshal     standard     coding       coding
/// ```
///
/// `B` must exceed `A`, so each upgrade moves to the era the peer sets of the epochs before it
/// already name ([Plan::peer_sets]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    /// Number of heights in an epoch. It must exceed one.
    pub epoch_length: NonZeroU64,

    /// First epoch of [Era::MlDsa] and [Dissemination::Coding] (`A`).
    pub ml_dsa_epoch: Epoch,

    /// First epoch of [Era::FnDsa] (`B`).
    pub fn_dsa_epoch: Epoch,
}

impl Plan {
    /// Returns the plan that runs [Era::Classical] on [Dissemination::Standard] before
    /// `ml_dsa_epoch`, [Era::MlDsa] on [Dissemination::Coding] from `ml_dsa_epoch`, and
    /// [Era::FnDsa] on [Dissemination::Coding] from `fn_dsa_epoch`.
    ///
    /// # Panics
    ///
    /// Panics if `ml_dsa_epoch` is zero or `fn_dsa_epoch` does not exceed it.
    pub const fn new(epoch_length: NonZeroU64, ml_dsa_epoch: Epoch, fn_dsa_epoch: Epoch) -> Self {
        assert!(!ml_dsa_epoch.is_zero(), "ml_dsa_epoch must be non-zero");
        assert!(
            fn_dsa_epoch.get() > ml_dsa_epoch.get(),
            "fn_dsa_epoch must exceed ml_dsa_epoch"
        );
        Self {
            epoch_length,
            ml_dsa_epoch,
            fn_dsa_epoch,
        }
    }

    /// Returns the epocher that maps each height to its epoch.
    pub const fn epocher(&self) -> FixedEpocher {
        FixedEpocher::new(self.epoch_length)
    }

    /// Returns the era `epoch` belongs to.
    pub const fn era(&self, epoch: Epoch) -> Era {
        if epoch.get() < self.ml_dsa_epoch.get() {
            Era::Classical
        } else if epoch.get() < self.fn_dsa_epoch.get() {
            Era::MlDsa
        } else {
            Era::FnDsa
        }
    }

    /// Returns the marshal dissemination mode `epoch` runs under.
    pub const fn dissemination(&self, epoch: Epoch) -> Dissemination {
        if epoch.get() < self.ml_dsa_epoch.get() {
            Dissemination::Standard
        } else {
            Dissemination::Coding
        }
    }

    /// Returns the peer sets a node registers when it enters `epoch`, as the id of each set and
    /// the era of the suites it names, in the order to register them.
    ///
    /// An epoch before `B` registers the next era's set first and its own era's set on top.
    /// Lookup dials with the newest suite. A disconnected peer can reconnect with any tracked
    /// suite:
    ///
    /// ```text
    ///   e <  A       set 2e: MlDsa   set 2e + 1: Classical   dials Classical
    ///   A <= e < B   set 2e: FnDsa   set 2e + 1: MlDsa       dials MlDsa
    ///   e >= B       set 2e: FnDsa   -                       dials FnDsa
    /// ```
    pub fn peer_sets(&self, epoch: Epoch) -> Vec<(u64, Era)> {
        let first = epoch
            .get()
            .checked_mul(2)
            .expect("peer set id must fit in u64");
        match self.era(epoch) {
            Era::Classical => vec![(first, Era::MlDsa), (first + 1, Era::Classical)],
            Era::MlDsa => vec![(first, Era::FnDsa), (first + 1, Era::MlDsa)],
            Era::FnDsa => vec![(first, Era::FnDsa)],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    const PLAN: Plan = Plan::new(NZU64!(10), Epoch::new(2), Epoch::new(5));

    /// Checks that the era changes at each upgrade epoch and the marshal changes only at the
    /// first.
    #[test]
    fn era_changes_at_each_upgrade_epoch() {
        for (epoch, era, dissemination) in [
            (0, Era::Classical, Dissemination::Standard),
            (1, Era::Classical, Dissemination::Standard),
            (2, Era::MlDsa, Dissemination::Coding),
            (4, Era::MlDsa, Dissemination::Coding),
            (5, Era::FnDsa, Dissemination::Coding),
            (9, Era::FnDsa, Dissemination::Coding),
        ] {
            assert_eq!(PLAN.era(Epoch::new(epoch)), era);
            assert_eq!(PLAN.dissemination(Epoch::new(epoch)), dissemination);
        }
    }

    /// Checks that peer set ids increase from one epoch to the next, that an epoch before the
    /// last era names the next era first, and that every epoch ends on its own era.
    #[test]
    fn peer_sets_increase_and_end_on_the_era() {
        let mut last = None;
        for epoch in (0..8).map(Epoch::new) {
            let era = PLAN.era(epoch);
            let sets = PLAN.peer_sets(epoch);
            for (id, _) in &sets {
                assert!(last < Some(*id));
                last = Some(*id);
            }
            let next = match era {
                Era::Classical => Era::MlDsa,
                Era::MlDsa | Era::FnDsa => Era::FnDsa,
            };
            assert_eq!(sets[0].1, next);
            assert_eq!(sets.last().unwrap().1, era);
        }
    }

    /// Returns the epochs in which a node that runs through both upgrades of `plan` evicts the
    /// last classical set and the last ML-DSA set.
    fn evictions(plan: Plan) -> (u64, u64) {
        let mut tracked = VecDeque::new();
        let mut evicted = [None, None];
        let mut epoch = 0;
        while evicted.contains(&None) {
            for (_, era) in plan.peer_sets(Epoch::new(epoch)) {
                tracked.push_back(era);
                if tracked.len() > TRACKED_PEER_SETS.get() {
                    tracked.pop_front();
                }
            }
            for (slot, era) in evicted.iter_mut().zip([Era::Classical, Era::MlDsa]) {
                if slot.is_none() && !tracked.contains(&era) {
                    *slot = Some(epoch);
                }
            }
            epoch += 1;
        }
        (evicted[0].unwrap(), evicted[1].unwrap())
    }

    /// Checks the epochs in which a node that runs through both upgrades evicts the last set of
    /// each earlier era, as [TRACKED_PEER_SETS] states.
    #[test]
    fn old_eras_are_evicted_on_schedule() {
        let default = Plan::new(NZU64!(40), Epoch::new(2), Epoch::new(6));
        assert_eq!(evictions(default), (13, 21));
        let shortest = Plan::new(NZU64!(5), Epoch::new(1), Epoch::new(2));
        assert_eq!(evictions(shortest), (15, 17));

        let a = 2;
        for b in a + 1..a + 12 {
            let (classical, ml_dsa) =
                evictions(Plan::new(NZU64!(10), Epoch::new(a), Epoch::new(b)));
            if b >= a + 8 {
                assert_eq!(classical, a + 7);
            } else {
                assert_eq!(classical, 2 * a + 15 - b);
            }
            assert_eq!(ml_dsa, b + 15);
        }
    }
}
