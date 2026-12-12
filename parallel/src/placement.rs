//! Explicit placement of a [`Rayon`](crate::Rayon) strategy's workers, and the host facts a
//! planner needs to choose it.
//!
//! A [`Plan`] lists a pool's groups in worker order, each with its width and the CPUs its
//! workers may run on. [`Rayon::with_plan`](crate::Rayon::with_plan) builds a strategy with
//! exactly those groups when the building thread's mask allows two or more cores in at least two
//! last-level cache domains, and otherwise one unhomed group that writes no mask. A plan with
//! [forced masks](Plan::with_forced_masks) keeps its groups and their masks in that case too, and
//! without a known topology, but no group then has a home domain.
//!
//! [`host`] reports the host's last-level cache domains and SMT cores as read once from sysfs,
//! the same snapshot the strategies place their groups by. It is `None` off Linux, under Miri,
//! which reads no topology, and when sysfs is unreadable.

use core::num::NonZeroUsize;

/// One group of a planned pool: how many workers it has and the CPUs they may run on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Home {
    width: NonZeroUsize,
    cpus: Vec<usize>,
}

impl Home {
    /// A group of `width` workers that may run on `cpus`. Its workers request those of the
    /// listed CPUs the building thread may use, ignoring any a CPU mask cannot hold. A list
    /// without such a CPU leaves the group without a mask: its workers keep the building thread's
    /// mask. The group's home is the last-level cache domain holding every requested CPU. A list
    /// spanning domains still gives the workers its mask, but no home.
    pub fn new(width: NonZeroUsize, cpus: impl IntoIterator<Item = usize>) -> Self {
        let mut cpus: Vec<usize> = cpus.into_iter().collect();
        cpus.sort_unstable();
        cpus.dedup();
        Self { width, cpus }
    }

    /// The group's worker count.
    pub const fn width(&self) -> NonZeroUsize {
        self.width
    }

    /// The CPUs the group's workers may run on, in ascending order.
    pub fn cpus(&self) -> &[usize] {
        &self.cpus
    }
}

/// The groups of a strategy's pool, in worker order, whether a call may move its caller, and
/// whether the groups' masks apply where no group can have a home domain.
///
/// A call from a thread outside every pool that runs on one group may be moved into that group's
/// home domain for the call when nudging is allowed. Runtimes that place their own threads
/// disallow it, which is the default.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    homes: Vec<Home>,
    allow_nudge: bool,
    forced_masks: bool,
}

impl Plan {
    /// A plan of `homes`, in worker order, that never moves a caller and writes no mask where
    /// no group can have a home domain.
    pub fn new(homes: impl IntoIterator<Item = Home>) -> Self {
        Self {
            homes: homes.into_iter().collect(),
            allow_nudge: false,
            forced_masks: false,
        }
    }

    /// Sets whether a call may move its caller into its group's home domain.
    pub const fn with_nudge(mut self, allow: bool) -> Self {
        self.allow_nudge = allow;
        self
    }

    /// Sets whether the groups and their masks apply even where the building thread may use two
    /// or more cores in fewer than two last-level cache domains, or the topology is unknown. No
    /// group then has a home domain, so calls are not routed by domain. Explicit layouts that
    /// reserve CPUs inside one domain need this.
    pub const fn with_forced_masks(mut self, forced: bool) -> Self {
        self.forced_masks = forced;
        self
    }

    /// The planned groups, in worker order.
    pub fn homes(&self) -> &[Home] {
        &self.homes
    }

    /// Whether a call may move its caller into its group's home domain.
    pub const fn allow_nudge(&self) -> bool {
        self.allow_nudge
    }

    /// Whether the groups and their masks apply where no group can have a home domain.
    pub const fn forced_masks(&self) -> bool {
        self.forced_masks
    }

    /// The total worker count of the planned groups.
    pub fn parallelism(&self) -> usize {
        self.homes
            .iter()
            .fold(0usize, |total, home| total.saturating_add(home.width.get()))
    }
}

cfg_if::cfg_if! {
    if #[cfg(target_os = "linux")] {
        /// The host's last-level cache domains and SMT cores, read from sysfs once per process.
        #[derive(Clone, Copy)]
        pub struct Host {
            topology: &'static crate::topology::Topology,
        }

        /// The host's topology, or `None` when sysfs is unreadable or describes no domain.
        pub fn host() -> Option<Host> {
            crate::topology::topology().map(|topology| Host { topology })
        }

        impl Host {
            /// Each last-level cache domain's CPUs in ascending order, with domains ordered by
            /// their lowest CPU. Domains are disjoint, and a CPU in none of them has an unreadable
            /// or inconsistent cache description.
            pub fn domains(&self) -> impl Iterator<Item = &'static [usize]> + use<> {
                let topology: &'static crate::topology::Topology = self.topology;
                topology.domains().iter().map(|domain| domain.cpus())
            }

            /// The physical core of `cpu`, named by the lowest CPU among its SMT siblings, or
            /// `cpu` itself when its siblings are unknown.
            pub fn core(&self, cpu: usize) -> usize {
                self.topology.core_of(cpu)
            }
        }
    } else {
        /// The host's last-level cache domains and SMT cores, which this platform does not
        /// report.
        #[derive(Clone, Copy)]
        pub struct Host {
            _private: (),
        }

        /// The host's topology, which this platform does not report.
        pub const fn host() -> Option<Host> {
            None
        }

        impl Host {
            /// Each last-level cache domain's CPUs, of which there are none here.
            pub fn domains(&self) -> impl Iterator<Item = &'static [usize]> + use<> {
                core::iter::empty()
            }

            /// The physical core of `cpu`, which is `cpu` itself here.
            pub const fn core(&self, cpu: usize) -> usize {
                cpu
            }
        }
    }
}

impl core::fmt::Debug for Host {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Host")
            .field("domains", &self.domains().collect::<Vec<_>>())
            .finish()
    }
}
