//! The upgrade plan and shared parameters.
//!
//! ML-DSA-65 and then FN-DSA-512 authenticate handshakes and sign consensus certificates. The
//! key exchange moves from ML-KEM-768 to ML-KEM-1024. An optional last upgrade uses
//! SLH-DSA identities and WOTS+C for both streams and consensus votes.
//!
//! ```text
//!   Plan::era(epoch) --> Era::committee --> engine's certificate scheme
//!                    --> Epochs::name --> marshal's schedule
//!                    --> Plan::peer_sets --> Network::peer_set for each registered era
//! ```

pub use crate::types::{Dissemination, Era};
use commonware_consensus::{
    simplex::{marshal::coding::types::coding_config_for_participants, scheme},
    types::{Epoch, FixedEpocher},
};
use commonware_cryptography::reed_solomon::Encoder;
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

/// KEM of the post-quantum handshakes before [Era::MlKem1024], which runs ML-KEM-1024.
pub type Kem = MlKem768;

/// [Kem] instance the post-quantum handshakes before [Era::MlKem1024] run.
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
/// A node accepts a suite until it evicts the last set that names it. Each epoch
/// registers two sets until the last upgrade and one thereafter ([Plan::peer_sets]).
/// These are the eviction epochs with the default schedule.
///
/// ```text
///   suite of    last set     evicted on entering epoch
///   Classical   2A - 1 = 3    9
///   MlDsa       2B - 1 = 11   13
///   FnDsa       2C - 1 = 19   21
///   Rekeyed     2D - 1 = 27   29
/// ```
///
/// This is the grace period in which a node that is behind can still connect. The README states
/// who reaches whom.
pub(crate) const TRACKED_PEER_SETS: NonZeroUsize = NZUsize!(16);

/// Size of a page in the storage page cache.
pub const PAGE_SIZE: NonZeroU16 = NZU16!(1024);

/// Number of pages the storage page cache holds.
pub const PAGE_CACHE_SIZE: NonZeroUsize = NZUsize!(16);

/// Size of the buffers that journals read and write through.
pub const IO_BUFFER_SIZE: NonZeroUsize = NZUsize!(2048);

/// Views per voter journal section.
pub const VIEWS_PER_SECTION: NonZeroU64 = NZU64!(1024);

/// Finalized blocks and certificates per archive section.
pub const ITEMS_PER_SECTION: NonZeroU64 = NZU64!(16);

/// Clock drift a handshake tolerates.
pub const SYNCHRONY_BOUND: Duration = Duration::from_secs(5);

/// Age after which a handshake message is rejected.
pub const MAX_HANDSHAKE_AGE: Duration = Duration::from_secs(10);

/// Returns whether the coding marshal can erasure code blocks for `validators` voters.
///
/// Coding needs at least four voters, and the Reed-Solomon coder bounds the shard counts.
pub fn supports_validators(validators: u16) -> bool {
    if validators < 4 {
        return false;
    }
    let coding = coding_config_for_participants(validators);
    Encoder::supports(
        usize::from(coding.minimum_shards.get()),
        usize::from(coding.extra_shards.get()),
    )
}

/// When the network changes its cryptography. Every node must hold the same plan.
///
/// ```text
///   epochs    0 .. A-1    A .. B-1   B .. C-1   C .. D-1   D ..        E .. (optional)
///   era       Classical   MlDsa      FnDsa      Rekeyed    MlKem1024   WotsC
///   marshal   standard    coding     coding     coding     coding      coding
/// ```
///
/// The first epochs strictly increase, so each upgrade moves to the era the peer sets of the
/// epochs before it already name ([Plan::peer_sets]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    /// Number of heights in an epoch. It exceeds one.
    epoch_length: NonZeroU64,

    /// First epoch of [Era::MlDsa] and [Dissemination::Coding] (`A`).
    ml_dsa_epoch: Epoch,

    /// First epoch of [Era::FnDsa] (`B`).
    fn_dsa_epoch: Epoch,

    /// First epoch of [Era::Rekeyed] (`C`).
    rekeyed_epoch: Epoch,

    /// First epoch of [Era::MlKem1024] (`D`).
    ml_kem_1024_epoch: Epoch,

    /// First epoch of [Era::WotsC] (`E`) and the run id that separates signing trees.
    wots_c: Option<(Epoch, u64)>,
}

impl Plan {
    /// Returns the plan that starts [Era::MlDsa], [Era::FnDsa], [Era::Rekeyed], and
    /// [Era::MlKem1024] at the epochs `starts` lists, in that order (`[A, B, C, D]`).
    /// [Era::Classical] runs on [Dissemination::Standard] and every later era on
    /// [Dissemination::Coding].
    ///
    /// # Panics
    ///
    /// Panics if `epoch_length` is one, if `A` is zero, or if `starts` does not strictly increase.
    pub const fn new(epoch_length: NonZeroU64, starts: [u64; 4]) -> Self {
        let [a, b, c, d] = starts;
        assert!(epoch_length.get() > 1, "epoch length must exceed one");
        assert!(a > 0, "the first upgrade epoch must be non-zero");
        assert!(
            a < b && b < c && c < d,
            "upgrade epochs must strictly increase"
        );
        Self {
            epoch_length,
            ml_dsa_epoch: Epoch::new(a),
            fn_dsa_epoch: Epoch::new(b),
            rekeyed_epoch: Epoch::new(c),
            ml_kem_1024_epoch: Epoch::new(d),
            wots_c: None,
        }
    }

    /// Starts WOTS+C streams and votes at `epoch`. Reuse `run` on restart and choose
    /// a fresh value for each new network so no two runs spend the same keys.
    ///
    /// # Panics
    ///
    /// Panics if `epoch` does not follow the ML-KEM-1024 upgrade.
    pub const fn with_wots_c(mut self, epoch: u64, run: u64) -> Self {
        assert!(
            epoch > self.ml_kem_1024_epoch.get(),
            "WOTS+C must follow ML-KEM-1024"
        );
        self.wots_c = Some((Epoch::new(epoch), run));
        self
    }

    pub(crate) fn wots_c_run(&self) -> Option<u64> {
        self.wots_c.map(|(_, run)| run)
    }

    /// Returns the number of heights in an epoch.
    pub const fn epoch_length(&self) -> NonZeroU64 {
        self.epoch_length
    }

    /// Returns the epocher that maps each height to its epoch.
    pub const fn epocher(&self) -> FixedEpocher {
        FixedEpocher::new(self.epoch_length)
    }

    /// Returns the first epoch of `era`, or `None` if the plan omits it.
    pub const fn start(&self, era: Era) -> Option<Epoch> {
        Some(match era {
            Era::Classical => Epoch::zero(),
            Era::MlDsa => self.ml_dsa_epoch,
            Era::FnDsa => self.fn_dsa_epoch,
            Era::Rekeyed => self.rekeyed_epoch,
            Era::MlKem1024 => self.ml_kem_1024_epoch,
            Era::WotsC => {
                return match self.wots_c {
                    Some((epoch, _)) => Some(epoch),
                    None => None,
                };
            }
        })
    }

    /// Returns the era `epoch` belongs to.
    pub const fn era(&self, epoch: Epoch) -> Era {
        let epoch = epoch.get();
        if epoch < self.ml_dsa_epoch.get() {
            Era::Classical
        } else if epoch < self.fn_dsa_epoch.get() {
            Era::MlDsa
        } else if epoch < self.rekeyed_epoch.get() {
            Era::FnDsa
        } else if epoch < self.ml_kem_1024_epoch.get() {
            Era::Rekeyed
        } else if let Some((start, _)) = self.wots_c
            && epoch >= start.get()
        {
            Era::WotsC
        } else {
            Era::MlKem1024
        }
    }

    /// Returns the marshal dissemination mode `epoch` runs under.
    pub const fn dissemination(&self, epoch: Epoch) -> Dissemination {
        self.era(epoch).dissemination()
    }

    /// Returns the peer sets a node registers when it enters `epoch`, as the id of each set and
    /// the era of the suites it names, in the order to register them.
    ///
    /// An epoch before the last upgrade registers the next era first and its own era
    /// on top. Lookup dials a peer under the suite of its newest set first, and accepts a peer
    /// it has no link to under the suite of any tracked set:
    ///
    /// ```text
    ///   e <  A       set 2e: MlDsa       set 2e + 1: Classical   dials Classical
    ///   A <= e < B   set 2e: FnDsa       set 2e + 1: MlDsa       dials MlDsa
    ///   B <= e < C   set 2e: Rekeyed     set 2e + 1: FnDsa       dials FnDsa
    ///   C <= e < D   set 2e: MlKem1024   set 2e + 1: Rekeyed     dials Rekeyed
    ///   D <= e < E   set 2e: WotsC       set 2e + 1: MlKem1024   dials MlKem1024
    ///   last era     set 2e: current     -                       dials current
    /// ```
    pub fn peer_sets(&self, epoch: Epoch) -> Vec<(u64, Era)> {
        let first = epoch
            .get()
            .checked_mul(2)
            .expect("peer set id must fit in u64");
        let era = self.era(epoch);
        era.next()
            .filter(|next| self.start(*next).is_some())
            .map_or_else(
                || vec![(first, era)],
                |next| vec![(first, next), (first + 1, era)],
            )
    }

    /// Returns the peer sets a node that ran from genesis tracks once it has entered `epoch`,
    /// in the order it registered them: the last `TRACKED_PEER_SETS` sets of
    /// [Self::peer_sets] up to `epoch`.
    ///
    /// The network keeps no peer set across a restart, so a node that starts in `epoch`
    /// registers these. Peers that are behind then still reach it under the suites of earlier
    /// epochs.
    ///
    /// ```text
    ///   C = 3, D = 5, a node that starts in epoch 4, drawn for 4 tracked sets
    ///
    ///   epoch       2                      3                         4
    ///   sets        4: Rekeyed  5: FnDsa   6: MlKem1024  7: Rekeyed  8: MlKem1024  9: Rekeyed
    ///   registers                          ^----------------------------------------------^
    /// ```
    pub fn tracked(&self, epoch: Epoch) -> Vec<(u64, Era)> {
        // Every epoch registers at least one set, so no earlier epoch has a set to track.
        let limit = TRACKED_PEER_SETS.get();
        let oldest = epoch.get().saturating_sub(limit as u64 - 1);
        let mut sets: Vec<_> = (oldest..=epoch.get())
            .flat_map(|epoch| self.peer_sets(Epoch::new(epoch)))
            .collect();
        sets.drain(..sets.len().saturating_sub(limit));
        sets
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    const PLAN: Plan = Plan::new(NZU64!(10), [2, 5, 7, 9]);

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
            (6, Era::FnDsa, Dissemination::Coding),
            (7, Era::Rekeyed, Dissemination::Coding),
            (8, Era::Rekeyed, Dissemination::Coding),
            (9, Era::MlKem1024, Dissemination::Coding),
            (20, Era::MlKem1024, Dissemination::Coding),
        ] {
            assert_eq!(PLAN.era(Epoch::new(epoch)), era);
            assert_eq!(PLAN.dissemination(Epoch::new(epoch)), dissemination);
        }
        assert_eq!(PLAN.start(Era::WotsC), None);
        assert_eq!(PLAN.peer_sets(Epoch::new(9)), [(18, Era::MlKem1024)]);

        // Admit the new keys one era ahead, then prefer them at the scheduled epoch.
        let plan = PLAN.with_wots_c(11, 7);
        assert_eq!(
            plan.peer_sets(Epoch::new(10)),
            [(20, Era::WotsC), (21, Era::MlKem1024)]
        );
        assert_eq!(plan.peer_sets(Epoch::new(11)), [(22, Era::WotsC)]);
        for era in Era::ALL {
            assert_eq!(plan.era(plan.start(era).unwrap()), era);
        }
    }

    #[test]
    #[should_panic(expected = "WOTS+C must follow ML-KEM-1024")]
    fn wots_c_must_follow_ml_kem_1024() {
        let _ = PLAN.with_wots_c(9, 7);
    }

    /// Checks that a plan rejects an epoch of one height.
    #[test]
    #[should_panic(expected = "epoch length must exceed one")]
    fn epoch_length_must_exceed_one() {
        let _ = Plan::new(NZU64!(1), [2, 5, 7, 9]);
    }

    /// Checks that a plan rejects upgrade epochs that do not strictly increase.
    #[test]
    #[should_panic(expected = "upgrade epochs must strictly increase")]
    fn upgrade_epochs_must_increase() {
        let _ = Plan::new(NZU64!(10), [2, 5, 5, 9]);
    }

    /// Checks that peer set ids increase from one epoch to the next, that an epoch before the
    /// last era names the next era first, and that every epoch ends on its own era.
    #[test]
    fn peer_sets_increase_and_end_on_the_era() {
        let plan = PLAN.with_wots_c(11, 7);
        let mut last = None;
        for epoch in (0..12).map(Epoch::new) {
            let era = plan.era(epoch);
            let sets = plan.peer_sets(epoch);
            for (id, _) in &sets {
                assert!(last < Some(*id));
                last = Some(*id);
            }
            assert_eq!(sets[0].1, era.next().unwrap_or(era));
            assert_eq!(sets.last().unwrap().1, era);
            assert_eq!(sets.len(), if era == Era::WotsC { 1 } else { 2 });
        }
    }

    /// Returns the sets a node that enters every epoch up to `epoch` tracks, oldest first.
    fn run_through(plan: Plan, epoch: u64) -> VecDeque<(u64, Era)> {
        let mut tracked = VecDeque::new();
        for epoch in 0..=epoch {
            for set in plan.peer_sets(Epoch::new(epoch)) {
                tracked.push_back(set);
                if tracked.len() > TRACKED_PEER_SETS.get() {
                    tracked.pop_front();
                }
            }
        }
        tracked
    }

    /// Returns the epoch in which a node that runs through every upgrade of `plan` evicts the
    /// last set of each era before the last.
    fn evictions(plan: Plan) -> [u64; 4] {
        let eras = [Era::Classical, Era::MlDsa, Era::FnDsa, Era::Rekeyed];
        eras.map(|era| {
            (plan.start(era).unwrap().get()..)
                .find(|&epoch| {
                    run_through(plan, epoch)
                        .iter()
                        .all(|(_, named)| *named != era)
                })
                .unwrap()
        })
    }

    /// Checks that the validator count stays within what the coding marshal supports.
    #[test]
    fn validators_fit_the_coder() {
        assert!(!supports_validators(3));
        assert!(supports_validators(4));
        assert!(supports_validators(49_153));
        assert!(!supports_validators(49_154));
        assert!(!supports_validators(u16::MAX));
    }

    /// Checks the epochs in which a node that runs through every upgrade evicts the last set of
    /// each earlier era, as [TRACKED_PEER_SETS] states.
    #[test]
    fn old_eras_are_evicted_on_schedule() {
        let default = Plan::new(NZU64!(40), [2, 6, 10, 14]);
        assert_eq!(evictions(default), [9, 13, 21, 29]);
        let shortest = Plan::new(NZU64!(5), [1, 2, 3, 4]);
        assert_eq!(evictions(shortest), [13, 15, 17, 19]);
    }

    /// Checks that a node that starts in an epoch registers the sets it would track had it run
    /// from genesis, in increasing order.
    #[test]
    fn restart_registers_the_tracked_window() {
        for plan in [
            PLAN,
            PLAN.with_wots_c(11, 7),
            Plan::new(NZU64!(40), [2, 6, 10, 14]),
            Plan::new(NZU64!(5), [1, 2, 3, 4]),
        ] {
            for epoch in 0..40 {
                let tracked = plan.tracked(Epoch::new(epoch));
                assert_eq!(tracked, Vec::from(run_through(plan, epoch)));
                assert!(tracked.is_sorted_by_key(|(id, _)| *id));
                assert!(tracked.ends_with(&plan.peer_sets(Epoch::new(epoch))));
            }
        }
    }
}
