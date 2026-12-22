//! Places a call's work on groups of workers that prefer the calling thread's last-level cache.
//!
//! Threads in different last-level cache (LLC) domains pay far more to exchange cache lines than
//! threads in one domain, and the scheduler does not know which threads share data.
//!
//! An independent strategy sizes its worker groups from the widest cache domain in its
//! creator's mask, counting physical cores. A pool built with [`RayonPools`] uses logical CPUs
//! for both its group geometry and the shared allocator. A call runs its work on one group as
//! Local work, or on the whole pool as Wide work.
//!
//! # Homes
//!
//! A group's home is the domain whose allowed CPUs its workers request. Groups without a home float
//! over the CPUs left outside the homes when enough remain, and otherwise over the pool's CPUs.
//! Every request stays within the worker's inherited mask. The operating system may reject it.
//!
//! When the parallelism is not a multiple of the group width, the last group is narrower. It is
//! never homed or leased for Local work, so Local work always has the width the policy planned.
//!
//! ```text
//! host: three eight-CPU LLCs     strategy(16): one pool, groups of 7 + 7 + 2
//!
//!    domain A          domain B          domain C
//!  +------------+    +------------+    +------------+
//!  | cpu 0-7    |    | cpu 8-15   |    | cpu 16-23  |
//!  |            |    |            |    |            |
//!  | group 0    |    | group 1    |    | group 2    |
//!  | w0 .. w6   |    | w7 .. w13  |    | w14, w15   |
//!  | home: A    |    | home: B    |    | floating   |
//!  | 8 CPUs     |    | 8 CPUs     |    | 8 CPUs     |
//!  +------------+    +------------+    +------------+
//!
//! Local from A: group 0 only       Local from B: group 1 only
//! Wide: any worker in groups 0, 1, or 2
//! ```
//!
//! Without fixed homes (below), groups start unhomed. The first Local call from a domain can
//! home an idle group there if the domain has room for every worker in the group. Those workers
//! apply the request asynchronously.
//!
//! ```text
//!        group 0          group 1          event
//!  t0    unhomed, idle    unhomed, idle
//!  t1    home A, busy     unhomed, idle    A starts a local call on group 0
//!  t2    home A, busy     home B, busy     B starts a local call on group 1
//!  t3    home A, busy     home B, busy     C adds a local call to group 0
//!  t4    home A, idle     home B, idle     all three calls have returned
//!  t5    home A, idle     home B, busy     C starts a local call on group 1
//! ```
//!
//! When the pool has one worker per available CPU and those CPUs split evenly across two or
//! more domains of at least two CPUs each, every group takes a fixed home at startup. Independent
//! pools can also get fixed homes with one worker per core across equal-sized domains. Workers
//! request their masks after their start handlers return.
//!
//! ```text
//! host: two eight-CPU LLCs      strategy(16): one pool, groups of 8 + 8
//!
//!          domain A                         domain B
//!     +----------------+               +----------------+
//!     | cpu 0-7        |               | cpu 8-15       |
//!     | group 0: w0-7  |               | group 1: w8-15 |
//!     +----------------+               +----------------+
//!           fixed                             fixed
//! ```
//!
//! # Sharing a host
//!
//! [`RayonPools`] tries to fit whole groups across all pools before placing any remainder.
//! With A and B already running, two workers in C can take the spare CPUs. With three,
//! C runs independently and can overlap both A and B. Their shares stay intact.
//!
//! ```text
//! workers per pool       CPUs available to each pool
//!   A   B   C               cache 0      cache 1
//!   7   7   .              AAAAAAAA     BBBBBBBB
//!   7   7   2              AAAAAAAC     BBBBBBBC
//!   7   7   3              AAAAAAAA     BBBBBBBB
//!                          CCCCCCCC     CCCCCCCC
//! ```
//!
//! When Linux reports sibling hardware threads, the first pass prefers unused
//! physical cores within each cache. If pools must share cores, each pool still
//! prefers a thread on a core it does not yet use.
//!
//! Homes taken while a pool cannot join a split are temporary. They keep work local
//! during overload without preventing a later split. A new share keeps the homes it
//! can accommodate and lets the other groups float. Earlier homes stay fixed.
//! Other threads, including the caller, may run on any of these CPUs.
//!
//! # Calls
//!
//! Local work uses the group homed in the caller's domain, homing one if it can, and otherwise
//! leases the least loaded full group. Only that group's workers take the work, and the lease lasts
//! until the call returns. Wide work runs on any worker and is offered first to the group homed in
//! the caller's domain.
//!
//! A caller outside any `ThreadPool` may be restricted to the group's home domain for the call,
//! within its current mask. It requests its original mask back on return or unwind.
//!
//! # Spawned jobs
//!
//! A job spawned from outside the pool enters the shared Wide queue, so any idle worker can start
//! it. It prefers waking the group homed in its submitter's domain unless another thread, including
//! a worker, holds a lease there. Jobs submitted by the pool's own workers inherit their current
//! placement.
//!
//! In a pool with several groups, each group admits at most one such job per worker to learn
//! whether its descendants run on the starting worker's group or on the whole pool. Excess jobs,
//! and jobs that start on the narrower group, run Wide.
//!
//! ```text
//! job from thread T in domain D
//!   |
//!   +-- D unknown ----------------------------------------> least loaded group
//!   |
//!   +-- no group homed at D ------------------------------> home an idle group at D,
//!   |                                                       as a local call would,
//!   |                                                       or else least loaded group
//!   |
//!   +-- group homed at D, idle or leased only by T -------> that group
//!   |
//!   +-- group homed at D, leased by another thread -------> least loaded group
//!
//! selected group G (admission charged here)
//!   |
//!   v
//! shared queue, prefer G ----> any idle worker in group H
//!                               |
//!                               +-- admitted, Local, H has planned width --> Local(H)
//!                               |
//!                               +-- otherwise ----------------------------> Wide
//! ```
//!
//! # Platform limits
//!
//! Domains come from the kernel's sysfs cache topology, where each CPU's last-level cache is its
//! highest-level Data or Unified cache leaf. Every CPU in a domain must report the same cache
//! sharing list. On non-Linux platforms, under Miri, and on machines
//! whose possible-CPU count exceeds `cpu_set_t`'s capacity (where the affinity mask cannot be
//! read), a strategy is one unhomed group and never writes a mask.
//!
//! Every written mask, including a restored one, comes from an earlier read and omits CPUs that
//! were offline then. Linux 6.2 and newer can keep a written mask across cpuset changes, so a
//! restored caller and its later threads may not gain added CPUs. Older kernels can replace a
//! written mask with the cpuset's effective CPUs, undoing a group's confinement.
//!
//! A pool's workers inherit the mask of the thread that creates the pool, and its groups are sized
//! from that mask. [`RayonPools`] can narrow the workers' masks further when pools share a host.
//! A pool created inside a job or strategy call inherits the CPUs available there. On a homed
//! worker or during a call that moved its caller, that can be a single domain.

use crate::{
    Rayon, ThreadPool,
    rayon::{ThreadPoolBuildError, ThreadPoolBuilder},
};
use commonware_utils::sync::Mutex;
use std::{
    sync::{
        Arc,
        atomic::{AtomicU32, AtomicU64, Ordering},
    },
    thread::ThreadId,
};

/// The smallest domain capacity at which groups leave a worker of slack for other threads.
#[cfg(target_os = "linux")]
const SLACK_FROM: usize = 6;

/// The units a pool uses when sizing and homing its groups.
#[derive(Clone, Copy)]
enum Capacity {
    /// Logical CPUs, the units allocated by the shared registry.
    Cpus,
    /// Physical cores, the default for independent pools.
    Cores,
}

/// The cache snapshot and creator mask used to build a strategy.
#[cfg(target_os = "linux")]
type Affinity = (&'static Topology, CpuSet);

/// Platforms without cache placement have no affinity snapshot.
#[cfg(not(target_os = "linux"))]
type Affinity = ();

/// Reads the creator's affinity when the host has a usable topology.
fn creator_affinity() -> Option<Affinity> {
    #[cfg(target_os = "linux")]
    {
        Some((topology()?, thread_affinity()?))
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

cfg_if::cfg_if! {
    if #[cfg(target_os = "linux")] {
        use std::{
            cmp::Reverse,
            collections::{BTreeMap, VecDeque},
            sync::{OnceLock, Weak},
        };

        /// Byte size of `cpu_set_t`, as passed to the affinity syscalls.
        const CPU_SET_BYTES: usize = std::mem::size_of::<libc::cpu_set_t>();

        /// Number of CPUs a `cpu_set_t` can represent.
        const CPU_SETSIZE: usize = libc::CPU_SETSIZE as usize;

        /// A safe wrapper over the CPU affinity mask `libc::cpu_set_t`.
        #[derive(Clone, Copy)]
        struct CpuSet(libc::cpu_set_t);

        impl PartialEq for CpuSet {
            fn eq(&self, other: &Self) -> bool {
                // SAFETY: both sets are valid cpu_set_t values.
                unsafe { libc::CPU_EQUAL(&self.0, &other.0) }
            }
        }

        impl CpuSet {
            /// The empty set.
            const fn empty() -> Self {
                // SAFETY: an all-zero cpu_set_t is the valid empty set.
                Self(unsafe { std::mem::zeroed() })
            }

            /// Adds `cpu` to the set.
            ///
            /// # Panics
            ///
            /// Panics if `cpu` is at or past `CPU_SETSIZE`.
            fn set(&mut self, cpu: usize) {
                assert!(
                    cpu < CPU_SETSIZE,
                    "cpu must be below CPU_SETSIZE"
                );

                // SAFETY: cpu is below CPU_SETSIZE (asserted above) and the set is valid.
                unsafe { libc::CPU_SET(cpu, &mut self.0) };
            }

            /// Whether `cpu` is in the set (`false` past `CPU_SETSIZE`).
            fn contains(&self, cpu: usize) -> bool {
                if cpu >= CPU_SETSIZE {
                    return false;
                }

                // SAFETY: cpu is below CPU_SETSIZE (checked above) and the set is valid.
                unsafe { libc::CPU_ISSET(cpu, &self.0) }
            }

            /// The CPUs in the set, in ascending order.
            fn cpus(&self) -> impl Iterator<Item = usize> + '_ {
                (0..CPU_SETSIZE).filter(|&cpu| self.contains(cpu))
            }

            /// Parses a Linux CPU list of comma-separated IDs and inclusive ranges.
            fn parse(list: &str) -> Option<Self> {
                let mut set = Self::empty();
                for item in list.trim().split(',') {
                    if item.bytes().any(|byte| byte != b'-' && !byte.is_ascii_digit()) {
                        return None;
                    }
                    let (first, last) = item.split_once('-').unwrap_or((item, item));
                    let (first, last): (usize, usize) = (first.parse().ok()?, last.parse().ok()?);
                    if first > last || last >= CPU_SETSIZE {
                        return None;
                    }
                    for cpu in first..=last {
                        set.set(cpu);
                    }
                }
                Some(set)
            }

            /// A list everyone on it reports, returned only at its lowest CPU.
            fn agreed(reports: &[Option<Self>], cpu: usize) -> Option<Self> {
                let list = reports.get(cpu).copied().flatten()?;
                (list.cpus().next() == Some(cpu)
                    && list.cpus().all(|peer| reports.get(peer) == Some(&Some(list))))
                .then_some(list)
            }

            /// Claim the first `count` CPUs that no other worker has taken.
            fn reserve(
                &mut self,
                mut cpus: impl Iterator<Item = usize>,
                count: usize,
                taken: &mut Self,
            ) -> Option<()> {
                for _ in 0..count {
                    let cpu = cpus.find(|&cpu| !taken.contains(cpu))?;
                    self.set(cpu);
                    taken.set(cpu);
                }
                Some(())
            }

            /// The CPUs in both sets, with their count.
            fn intersection(&self, other: &Self) -> (Self, usize) {
                let mut mask = Self::empty();
                let mut count = 0;
                for cpu in self.cpus().filter(|&cpu| other.contains(cpu)) {
                    mask.set(cpu);
                    count += 1;
                }
                (mask, count)
            }

            /// The CPUs in this set but not in `other`, with their count.
            fn difference(&self, other: &Self) -> (Self, usize) {
                let mut mask = Self::empty();
                let mut count = 0;
                for cpu in self.cpus().filter(|&cpu| !other.contains(cpu)) {
                    mask.set(cpu);
                    count += 1;
                }
                (mask, count)
            }
        }

        /// Find a distinct CPU for each worker along the shortest chain of moves.
        fn match_cpus(choices: &[CpuSet]) -> Option<Vec<usize>> {
            let mut owner: Vec<Option<usize>> = vec![None; CPU_SETSIZE];
            let mut assigned = vec![0; choices.len()];
            let mut parent = vec![None; choices.len()];
            let mut queue = VecDeque::new();
            for start in 0..choices.len() {
                // Search from this worker until an eligible CPU is free. Each occupied
                // CPU leads to the worker that would have to move to release it.
                parent.fill(None);
                queue.clear();
                queue.push_back(start);
                let (mut worker, mut cpu) = 'search: loop {
                    let worker = queue.pop_front()?;
                    for cpu in choices[worker].cpus() {
                        let Some(other) = owner[cpu] else {
                            break 'search (worker, cpu);
                        };
                        if parent[other].is_none() {
                            parent[other] = Some(worker);
                            queue.push_back(other);
                        }
                    }
                };

                // Move from the free end back to the new worker.
                //
                //   C needs 0 -> A owns 0, can use 1 -> B owns 1, can use 2
                //   B takes 2 -> A takes 1 -> C takes 0
                loop {
                    owner[cpu] = Some(worker);
                    cpu = std::mem::replace(&mut assigned[worker], cpu);
                    let Some(previous) = parent[worker] else {
                        break;
                    };
                    worker = previous;
                }
            }
            Some(assigned)
        }

        /// The CPU choices for one pool at a membership change.
        struct Allocation<'a> {
            topology: &'a Topology,
            allowed: &'a CpuSet,

            /// Each group's width and home, in worker order.
            groups: Vec<(usize, Option<u16>)>,

            /// The current share on entry and the next share on return.
            share: Option<CpuSet>,

            /// CPUs claimed by this pool during the current attempt.
            reserved: CpuSet,
        }

        impl<'a> Allocation<'a> {
            fn workers(&self) -> usize {
                self.groups.iter().map(|(width, _)| width).sum()
            }

            /// Try all pools together. If they cannot fit, keep the existing split.
            fn split(plans: &mut [Self]) {
                // Sort references so the caller still receives each pool's own share.
                let mut ordered: Vec<_> = plans.iter_mut().collect();
                let mut taken = Self::place(&mut ordered).unwrap_or_else(|| {
                    // Only pools from the last split keep a share. Rebuild the set of
                    // CPUs they still use before handing out any that became free.
                    let mut taken = CpuSet::empty();
                    ordered.retain_mut(|plan| {
                        let Some(share) = plan.share else {
                            return false;
                        };
                        plan.reserved = share;
                        for cpu in share.cpus() {
                            taken.set(cpu);
                        }
                        true
                    });
                    taken
                });

                // The last pool in a split regains its independent placement.
                if let [last] = ordered.as_mut_slice() {
                    last.share = None;
                    return;
                }

                // Offer every pool its spare siblings first. Otherwise the first
                // pool in a cache could take the second thread of a peer's core.
                for plan in &mut ordered {
                    for core in plan.topology.domains.iter().flat_map(|domain| &domain.cores) {
                        plan.include_spares(core, &mut taken);
                    }
                }

                // Return any unclaimed CPUs to a pool that uses their cache.
                for plan in ordered {
                    for domain in &plan.topology.domains {
                        plan.include_spares(&domain.cpus, &mut taken);
                    }
                    plan.share = Some(plan.reserved);
                }
            }

            /// Prefer whole caches. Retry with individual CPU choices if a reservation
            /// could have taken a CPU another worker needs.
            fn place(plans: &mut [&mut Self]) -> Option<CpuSet> {
                if plans.len() < 2 {
                    return None;
                }

                // Give narrower masks first choice. On ties, single-worker pools
                // go last because they cannot take a home.
                plans.sort_by_cached_key(|plan| (plan.allowed.cpus().count(), plan.workers() == 1));

                // Only the spare sibling needs to be available to every pool.
                // Each pool can still reserve any CPU its creator allows.
                let common = plans[1..].iter().fold(*plans[0].allowed, |mask, plan| {
                    mask.intersection(plan.allowed).0
                });

                // Reserve full groups across all pools before a remainder can split one up.
                let mut taken = CpuSet::empty();
                if plans.iter_mut().all(|p| p.reserve_homes(&mut taken, &common).is_some())
                    && plans.iter_mut().all(|p| p.reserve_groups(&mut taken, &common).is_some())
                    && plans.iter_mut().all(|p| p.fill(&mut taken, &common).is_some())
                {
                    return Some(taken);
                }

                // With identical masks, every CPU in a home is interchangeable.
                // Floating workers can use any remaining CPU.
                if plans[1..].iter().all(|plan| plan.allowed == plans[0].allowed) {
                    return None;
                }

                // A home fixes the cache. Floating workers can use any CPU
                // available to the pool's creator.
                let mut choices = Vec::new();
                for plan in plans.iter() {
                    for &(width, home) in &plan.groups {
                        if choices.len() + width > CPU_SETSIZE {
                            return None;
                        }
                        let mask = home.map_or(*plan.allowed, |home| {
                            plan.topology.domains[usize::from(home)].within(plan.allowed).0
                        });
                        choices.extend(std::iter::repeat_n(mask, width));
                    }
                }

                // Replace the partial shares only after every worker has a CPU.
                let mut assigned = match_cpus(&choices)?.into_iter();
                let mut taken = CpuSet::empty();
                for plan in plans {
                    plan.reserved = CpuSet::empty();
                    for cpu in assigned.by_ref().take(plan.workers()) {
                        plan.reserved.set(cpu);
                        taken.set(cpu);
                    }
                }
                Some(taken)
            }

            /// Reserve one CPU per worker in the group's existing home.
            fn reserve_homes(&mut self, taken: &mut CpuSet, common: &CpuSet) -> Option<()> {
                self.reserved = CpuSet::empty();
                for &(width, home) in &self.groups {
                    let Some(home) = home else {
                        continue;
                    };
                    let domain = &self.topology.domains[usize::from(home)];
                    let cpus = domain.candidates(self.allowed, taken, &self.reserved, common);
                    self.reserved.reserve(cpus, width, taken)?;
                }
                Some(())
            }

            /// Order caches by free capacity, breaking ties with the previous share.
            fn available(&self, taken: &CpuSet) -> (CpuSet, Vec<&'a Domain>) {
                let (free, _) = self.allowed.difference(taken);
                let mut domains = self.topology.domains.iter().collect::<Vec<_>>();
                domains.sort_by_cached_key(|domain| {
                    (
                        Reverse(domain.cpus_in(&free).count()),
                        self.share.as_ref().is_none_or(|old| !domain.intersects(old)),
                    )
                });
                (free, domains)
            }

            /// Keep each full group in one cache while there is room.
            fn reserve_groups(&mut self, taken: &mut CpuSet, common: &CpuSet) -> Option<()> {
                let width = self.groups[0].0;
                let count = self.groups.iter()
                    .filter(|&&(size, home)| size == width && home.is_none())
                    .count();
                if count == 0 {
                    return Some(());
                }

                // Each domain contributes at most one home to a pool.
                let (free, domains) = self.available(taken);
                for domain in domains.into_iter().take(count) {
                    if domain.cpus_in(&free).count() < width {
                        break;
                    }
                    let cpus = domain.candidates(&free, taken, &self.reserved, common);
                    self.reserved.reserve(cpus, width, taken)?;
                }
                Some(())
            }

            fn fill(&mut self, taken: &mut CpuSet, common: &CpuSet) -> Option<()> {
                let remaining = self.workers() - self.reserved.cpus().count();
                if remaining == 0 {
                    return Some(());
                }

                // Pack the tail into caches already in use before opening another one.
                // CPUs missing from the cache snapshot are still eligible.
                let (free, mut domains) = self.available(taken);
                domains.sort_by_key(|domain| !domain.intersects(&self.reserved));
                let (occupied, reserved) = (*taken, self.reserved);
                let cpus = domains
                    .into_iter()
                    .flat_map(|domain| domain.candidates(&free, &occupied, &reserved, common))
                    .chain(free.cpus().filter(|&cpu| self.topology.domain_of(cpu).is_none()));
                self.reserved.reserve(cpus, remaining, taken)
            }

            fn include_spares(&mut self, cpus: &[usize], taken: &mut CpuSet) {
                if !cpus.iter().any(|&cpu| self.reserved.contains(cpu)) {
                    return;
                }
                for &cpu in cpus {
                    if self.allowed.contains(cpu) && !taken.contains(cpu) {
                        self.reserved.set(cpu);
                        taken.set(cpu);
                    }
                }
            }
        }

        /// The CPUs of one last-level cache domain.
        pub(crate) struct Domain {
            /// The domain's CPUs, in discovery order.
            cpus: Box<[usize]>,

            /// CPUs grouped by physical core, empty when no siblings were found.
            cores: Vec<Vec<usize>>,
        }

        impl Domain {
            /// The domain of `cpus`, each below `CPU_SETSIZE`.
            fn new(cpus: Vec<usize>) -> Self {
                Self {
                    cpus: cpus.into_boxed_slice(),
                    cores: Vec::new(),
                }
            }

            /// Groups threads by their confirmed core, keeping their discovery order.
            fn group_cores(&mut self, core_of: impl Fn(usize) -> usize) {
                let mut indices = BTreeMap::new();
                let mut cores = Vec::<Vec<usize>>::new();
                for &cpu in &self.cpus {
                    let index = *indices.entry(core_of(cpu)).or_insert_with(|| {
                        cores.push(Vec::new());
                        cores.len() - 1
                    });
                    cores[index].push(cpu);
                }
                if cores.len() < self.cpus.len() {
                    self.cores = cores;
                }
            }

            /// A core is available when the mask includes any of its threads.
            fn cores_in(&self, mask: &CpuSet) -> usize {
                if self.cores.is_empty() {
                    return self.cpus_in(mask).count();
                }
                self.cores
                    .iter()
                    .filter(|core| core.iter().any(|&cpu| mask.contains(cpu)))
                    .count()
            }

            /// Try one eligible thread per core before reusing a core. Prefer idle
            /// cores that leave a spare thread every pool can use.
            fn candidates<'a>(
                &'a self,
                allowed: &'a CpuSet,
                taken: &CpuSet,
                reserved: &CpuSet,
                common: &CpuSet,
            ) -> impl Iterator<Item = usize> + 'a {
                // Keep discovery order among cores with the same priority.
                let mut idle_with_spare = Vec::new();
                let mut other_idle = Vec::new();
                let mut shared = Vec::new();
                for core in &self.cores {
                    if core.iter().any(|&cpu| reserved.contains(cpu)) {
                        continue;
                    }
                    let mut eligible = core
                        .iter()
                        .copied()
                        .filter(|&cpu| allowed.contains(cpu) && !taken.contains(cpu));
                    let Some(cpu) = eligible.next() else {
                        continue;
                    };
                    if core.iter().any(|&cpu| taken.contains(cpu)) {
                        shared.push(cpu);
                    } else if eligible.any(|sibling| common.contains(sibling)) {
                        idle_with_spare.push(cpu);
                    } else {
                        other_idle.push(cpu);
                    }
                }

                // Include every eligible CPU at the end. Reservation skips CPUs already taken.
                idle_with_spare
                    .into_iter()
                    .chain(other_idle)
                    .chain(shared)
                    .chain(self.cpus_in(allowed))
            }

            fn cpus_in<'a>(&'a self, mask: &'a CpuSet) -> impl Iterator<Item = usize> + 'a {
                self.cpus.iter().copied().filter(|&cpu| mask.contains(cpu))
            }

            fn intersects(&self, mask: &CpuSet) -> bool {
                self.cpus_in(mask).next().is_some()
            }

            /// The domain's CPUs that `allowed` also contains, and how many there are. The scan
            /// tests one bit per CPU in this domain.
            fn within(&self, allowed: &CpuSet) -> (CpuSet, usize) {
                let mut both = CpuSet::empty();
                let mut count = 0usize;
                for cpu in self.cpus_in(allowed) {
                    both.set(cpu);
                    count += 1;
                }
                (both, count)
            }
        }

        impl Capacity {
            /// Capacity allowed by the mask in one domain.
            fn in_domain(self, domain: &Domain, allowed: &CpuSet) -> usize {
                match self {
                    Self::Cpus => domain.cpus_in(allowed).count(),
                    Self::Cores => domain.cores_in(allowed),
                }
            }

            /// Whether the mask has capacity for at least `minimum` workers.
            fn fits(self, topology: &Topology, mask: &CpuSet, minimum: usize) -> bool {
                match self {
                    Self::Cpus => mask.cpus().take(minimum).count() == minimum,
                    Self::Cores => topology.has_cores(mask, minimum),
                }
            }
        }

        /// The calling thread's current affinity mask, or `None` when the kernel refuses the query.
        /// The kernel refuses it whenever the possible-CPU count exceeds `cpu_set_t`'s capacity.
        fn thread_affinity() -> Option<CpuSet> {
            let mut mask = CpuSet::empty();

            // SAFETY: pid 0 is the calling thread, and the set is a valid cpu_set_t of
            // `CPU_SET_BYTES` bytes.
            if unsafe { libc::sched_getaffinity(0, CPU_SET_BYTES, &mut mask.0) } != 0 {
                return None;
            }
            Some(mask)
        }

        /// Applies `mask` to the calling thread. Returns `false` when the kernel refuses.
        fn set_thread_affinity(mask: &CpuSet) -> bool {
            // SAFETY: pid 0 is the calling thread, and the set is a valid cpu_set_t of
            // `CPU_SET_BYTES` bytes.
            unsafe { libc::sched_setaffinity(0, CPU_SET_BYTES, &mask.0) == 0 }
        }

        /// The CPU the calling thread is running on, or `None` when the query fails. The answer is
        /// advisory because the thread may migrate immediately after.
        fn current_cpu() -> Option<usize> {
            // SAFETY: sched_getcpu takes no arguments and only returns a value (-1 on error).
            let cpu = unsafe { libc::sched_getcpu() };
            usize::try_from(cpu).ok()
        }

        /// The process-wide topology, detected on first use. Under Miri there is no discovery.
        pub(crate) fn topology() -> Option<&'static Topology> {
            static TOPOLOGY: OnceLock<Option<Topology>> = OnceLock::new();
            TOPOLOGY
                .get_or_init(|| {
                    if cfg!(miri) {
                        return None;
                    }
                    Topology::from_sysfs(std::path::Path::new("/sys/devices/system/cpu"))
                })
                .as_ref()
        }

        /// The host's last-level cache domains.
        pub(crate) struct Topology {
            /// Domain of each CPU, or `None` for a CPU whose cache topology was unreadable at
            /// detection time. A thread on such a CPU, or on one past the end of the table, has no
            /// domain, because a guessed domain could move its work away from its cache.
            cpu_to_domain: Box<[Option<u16>]>,

            /// Each domain's CPUs, indexed by domain.
            domains: Box<[Domain]>,

            /// The first hardware thread of each CPU's core, indexed by CPU.
            /// CPUs outside the snapshot each count as one core.
            cpu_to_core: Box<[usize]>,
        }

        /// A permanent assignment of one group to each equally sized domain with allowed CPUs.
        struct Partition {
            /// The workers per group, equal to each domain's allowed capacity.
            width: usize,

            /// Each group's home domain and the allowed CPUs of that domain, in group order.
            homes: Box<[(u16, CpuSet)]>,
        }

        /// The capacity, width and optional fixed homes chosen at pool creation.
        struct Layout {
            /// Units used for sizing the groups and checking their homes.
            capacity: Capacity,
            /// Width of a full group, or `None` for a single unhomed group.
            width: Option<usize>,
            /// Exact partition with a fixed home for every group.
            partition: Option<Partition>,
        }

        impl Topology {
            /// Partitions workers evenly across at least two domains of equal capacity. Every
            /// allowed CPU must belong to a domain and each domain must fit at least two workers.
            fn partition(
                &self,
                allowed: &CpuSet,
                parallelism: usize,
                capacity: Capacity,
            ) -> Option<Partition> {
                let mut width = 0;
                let mut homes = Vec::new();
                for (index, domain) in self.domains.iter().enumerate() {
                    let count = capacity.in_domain(domain, allowed);
                    if count == 0 {
                        continue;
                    }
                    if width == 0 {
                        width = count;
                    } else if count != width {
                        return None;
                    }
                    homes.push((u16::try_from(index).ok()?, domain.within(allowed).0));
                }
                let exact = homes.len() > 1
                    && width > 1
                    && homes.len() * width == parallelism
                    && allowed.cpus().all(|cpu| self.domain_of(cpu).is_some());
                exact.then(|| Partition {
                    width,
                    homes: homes.into_boxed_slice(),
                })
            }

            /// Returns each group's home mask, if any. Floating workers get a separate mask
            /// only if a group has a home and there is enough capacity outside all homes.
            fn reservations(
                &self,
                allowed: &CpuSet,
                groups: impl IntoIterator<Item = (usize, Option<u16>)>,
                capacity: Capacity,
            ) -> (Vec<Option<CpuSet>>, Option<CpuSet>) {
                // Reserve each home and count the workers that still float.
                let mut reserved = CpuSet::empty();
                let mut floating = 0;
                let homes: Vec<_> = groups
                    .into_iter()
                    .map(|(width, home)| {
                        let mask =
                            home.map(|home| self.domains[usize::from(home)].within(allowed).0);
                        if let Some(mask) = mask {
                            for cpu in mask.cpus() {
                                reserved.set(cpu);
                            }
                        } else {
                            floating += width;
                        }
                        mask
                    })
                    .collect();

                // Without homes, workers use their pool's share or their own startup masks.
                if homes.iter().all(Option::is_none) {
                    return (homes, None);
                }
                let (remainder, _) = allowed.difference(&reserved);
                (homes, capacity.fits(self, &remainder, floating).then_some(remainder))
            }

            /// The domain of `cpu`, or `None` when the snapshot does not cover it.
            fn domain_of(&self, cpu: usize) -> Option<u16> {
                self.cpu_to_domain.get(cpu).copied().flatten()
            }

            /// The domain of the CPU the calling thread is currently running on, or `None` when the
            /// query fails or the snapshot does not cover the CPU. The answer is advisory because
            /// the thread may migrate immediately after.
            fn current_domain(&self) -> Option<u16> {
                self.domain_of(current_cpu()?)
            }

            /// Whether `mask` includes at least `minimum` distinct physical cores.
            fn has_cores(&self, mask: &CpuSet, minimum: usize) -> bool {
                let mut seen = CpuSet::empty();
                mask.cpus()
                    .map(|cpu| self.cpu_to_core.get(cpu).copied().unwrap_or(cpu))
                    .filter(|&core| {
                        if seen.contains(core) {
                            return false;
                        }
                        seen.set(core);
                        true
                    })
                    .take(minimum)
                    .count()
                    == minimum
            }

            /// Selects an LLC by cache level before reading its sharing list.
            fn llc_list(cpu_dir: &std::path::Path) -> Option<CpuSet> {
                let mut best = None;
                for entry in std::fs::read_dir(cpu_dir.join("cache")).ok()?.flatten() {
                    if !entry.file_name().to_string_lossy().starts_with("index") {
                        continue;
                    }
                    let leaf = entry.path();
                    let Ok(kind) = std::fs::read_to_string(leaf.join("type")) else {
                        continue;
                    };
                    if !matches!(kind.trim(), "Data" | "Unified") {
                        continue;
                    }
                    let Some(level) = std::fs::read_to_string(leaf.join("level"))
                        .ok()
                        .and_then(|s| s.trim().parse::<u32>().ok())
                    else {
                        continue;
                    };
                    // Break ties consistently across different sysfs enumeration orders.
                    if best.as_ref().is_none_or(|(best_level, best_leaf)| {
                        level > *best_level || (level == *best_level && leaf < *best_leaf)
                    }) {
                        best = Some((level, leaf));
                    }
                }
                let (_, leaf) = best?;
                CpuSet::parse(&std::fs::read_to_string(leaf.join("shared_cpu_list")).ok()?)
            }

            /// Reads the cache and SMT sharing lists from the sysfs CPU directory.
            fn from_sysfs(root: &std::path::Path) -> Option<Self> {
                let mut cpus = Vec::new();
                let mut caches = Vec::new();
                let mut siblings = Vec::new();
                for entry in std::fs::read_dir(root).ok()?.flatten() {
                    let name = entry.file_name();
                    let Some(cpu) = name.to_str().and_then(|name| name.strip_prefix("cpu")) else {
                        continue;
                    };
                    if cpu.is_empty() || !cpu.bytes().all(|digit| digit.is_ascii_digit()) {
                        continue;
                    }
                    let cpu = cpu
                        .parse::<usize>()
                        .ok()
                        .filter(|&cpu| cpu < CPU_SETSIZE)?;
                    cpus.push(cpu);
                    if cpu >= caches.len() {
                        caches.resize(cpu + 1, None);
                        siblings.resize(cpu + 1, None);
                    }
                    let path = entry.path();
                    caches[cpu] = Self::llc_list(&path);
                    // core_cpus_list and thread_siblings_list expose the same kernel mask.
                    siblings[cpu] = std::fs::read_to_string(path.join("topology/core_cpus_list"))
                        .or_else(|err| {
                            if err.kind() == std::io::ErrorKind::NotFound {
                                std::fs::read_to_string(path.join("topology/thread_siblings_list"))
                            } else {
                                Err(err)
                            }
                        })
                        .ok()
                        .and_then(|list| CpuSet::parse(&list));
                }
                Self::from_reports(&cpus, &caches, &siblings)
            }

            /// Accepts only lists confirmed by every named CPU. A missing or disputed SMT
            /// list counts as an independent core. Each accepted core must be inside one cache.
            fn from_reports(
                cpus: &[usize],
                caches: &[Option<CpuSet>],
                siblings: &[Option<CpuSet>],
            ) -> Option<Self> {
                let mut cache_of = vec![None; caches.len()];
                for cpu in 0..caches.len() {
                    if let Some(cache) = CpuSet::agreed(caches, cpu) {
                        for member in cache.cpus() {
                            cache_of[member] = Some(cpu);
                        }
                    }
                }

                let mut core_of: Vec<_> = (0..caches.len()).collect();
                for (cpu, cache) in cache_of.iter().copied().enumerate() {
                    if let Some(cache) = cache
                        && let Some(core) = CpuSet::agreed(siblings, cpu)
                        && core.cpus().all(|peer| cache_of.get(peer) == Some(&Some(cache)))
                    {
                        for peer in core.cpus() {
                            core_of[peer] = cpu;
                        }
                    }
                }

                // Keep the allocator's existing discovery order within and across caches.
                let mut indices = BTreeMap::new();
                let mut domains = Vec::<Vec<usize>>::new();
                for &cpu in cpus {
                    let Some(cache) = cache_of[cpu] else {
                        continue;
                    };
                    let index = *indices.entry(cache).or_insert_with(|| {
                        domains.push(Vec::new());
                        domains.len() - 1
                    });
                    domains[index].push(cpu);
                }

                let domains = domains.into_iter().map(|cpus| {
                    let mut domain = Domain::new(cpus);
                    domain.group_cores(|cpu| core_of[cpu]);
                    domain
                });
                Self::from_domains(domains.collect())
            }

            /// Indexes the accepted cache domains and physical cores.
            fn from_domains(domains: Vec<Domain>) -> Option<Self> {
                let max_cpu = domains.iter().flat_map(|domain| &domain.cpus).copied().max()?;
                if max_cpu >= CPU_SETSIZE {
                    return None;
                }
                let mut cpu_to_domain = vec![None; max_cpu + 1];
                let mut cpu_to_core: Vec<_> = (0..=max_cpu).collect();
                for (index, domain) in domains.iter().enumerate() {
                    for &cpu in &domain.cpus {
                        cpu_to_domain[cpu] = Some(u16::try_from(index).ok()?);
                    }
                    for core in &domain.cores {
                        for &cpu in core {
                            cpu_to_core[cpu] = core[0];
                        }
                    }
                }
                Some(Self {
                    cpu_to_domain: cpu_to_domain.into_boxed_slice(),
                    domains: domains.into_boxed_slice(),
                    cpu_to_core: cpu_to_core.into_boxed_slice(),
                })
            }

            /// Builds fixture domains from labels, preserving the supplied discovery order.
            #[cfg(test)]
            fn from_lists(lists: &[(usize, String)]) -> Option<Self> {
                let mut labels = Vec::new();
                let mut domains: Vec<Vec<usize>> = Vec::new();
                for (cpu, label) in lists {
                    let domain = labels.iter().position(|&other| other == label).unwrap_or_else(|| {
                        labels.push(label);
                        domains.push(Vec::new());
                        domains.len() - 1
                    });
                    domains[domain].push(*cpu);
                }
                Self::from_domains(domains.into_iter().map(Domain::new).collect())
            }
        }

        /// A start handler can run broadcasts while it waits on another pool. Keep the
        /// latest request until the handler has set the worker's own CPU restrictions.
        #[derive(Clone, Copy)]
        enum WorkerMask {
            Starting,
            Pending {
                preferred: Option<CpuSet>,
                minimum: usize,
                share: Option<CpuSet>,
            },
            Ready(Option<CpuSet>),
        }

        std::thread_local! {
            static MASK: std::cell::Cell<WorkerMask> =
                const { std::cell::Cell::new(WorkerMask::Starting) };
        }

        /// Applies the latest request, or the initial home if no request has arrived.
        fn start_mask(topology: &Topology, capacity: Capacity, home: Option<CpuSet>) {
            let previous = MASK.replace(WorkerMask::Ready(thread_affinity()));
            if let WorkerMask::Pending { preferred, minimum, share } = previous {
                apply_mask(topology, capacity, preferred, minimum, share);
            } else if let Some(home) = home {
                apply_mask(topology, capacity, Some(home), 2, None);
            }
        }

        /// Try the preferred CPUs, then the pool's share, then the worker's startup mask.
        fn apply_mask(
            topology: &Topology,
            capacity: Capacity,
            preferred: Option<CpuSet>,
            minimum: usize,
            share: Option<CpuSet>,
        ) {
            // A broadcast can arrive before the start handler sets the worker's mask.
            let inherited = match MASK.get() {
                WorkerMask::Starting | WorkerMask::Pending { .. } => {
                    MASK.set(WorkerMask::Pending { preferred, minimum, share });
                    return;
                }
                WorkerMask::Ready(Some(inherited)) => inherited,
                WorkerMask::Ready(None) => return,
            };

            // Linux can silently drop CPUs that went offline or left the worker's cpuset
            // after startup. Check the pool's capacity minimum before and after each write.
            for candidate in preferred.into_iter().chain(share) {
                let (mask, _) = candidate.intersection(&inherited);
                if !capacity.fits(topology, &mask, minimum) || !set_thread_affinity(&mask) {
                    continue;
                }
                if thread_affinity().is_some_and(|actual| {
                    capacity.fits(topology, &actual.intersection(&mask).0, minimum)
                }) {
                    return;
                }
            }

            // Linux still enforces the current cpuset when restoring the startup mask.
            set_thread_affinity(&inherited);
        }

        /// Requests the calling thread's original mask, as read before the nudge, when dropped.
        pub(crate) struct Restore(CpuSet);

        impl Drop for Restore {
            fn drop(&mut self) {
                set_thread_affinity(&self.0);
            }
        }

        /// Read each worker's CPU mask after earlier placement requests run.
        /// Waits for all workers to service a broadcast. Returns `None` if the cache
        /// topology or a worker's mask is unavailable.
        #[cfg(any(test, all(not(miri), feature = "test-utils")))]
        pub fn worker_cpu_masks(strategy: &Rayon) -> Option<Vec<Vec<usize>>> {
            topology()?;
            strategy
                .groups
                .pool()
                .broadcast(|_| thread_affinity().map(|mask| mask.cpus().collect()))
                .into_iter()
                .collect()
        }

        /// The CPUs the calling thread may currently use.
        #[cfg(test)]
        fn allowed_cpus() -> Vec<usize> {
            let mask = thread_affinity().expect("affinity mask must be readable");
            (0..CPU_SETSIZE).filter(|&cpu| mask.contains(cpu)).collect()
        }
    }
}

/// A guard that leaves the caller's affinity unchanged.
#[cfg(not(target_os = "linux"))]
pub(crate) struct Restore;

#[cfg(test)]
std::thread_local! {
    /// A domain tests assign to the calling thread in place of the one the kernel reports, so the
    /// group logic can be driven on any platform.
    static FAKE_DOMAIN: std::cell::Cell<Option<u16>> = const { std::cell::Cell::new(None) };

    /// A pause tests insert into the calling thread's next `local` call whose first home lookup
    /// misses, so another caller can home a group before the call decides what to do.
    static HOMING_SCAN_PAUSE: std::cell::Cell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::Cell::new(None) };
}

/// The [`Lease::Tracked`] claims in flight on a group. The group is idle while it has none.
/// Claims, releases, and homing all hold the group's lock on this state, so a group found idle
/// gains no tracked work before it is homed.
#[derive(Debug)]
struct State {
    /// The tick of the group's latest claim of any kind, so [`Groups::least_loaded`] breaks ties
    /// toward the group used least recently.
    last_used: u64,

    /// Each submitting thread with leases on this group and its lease count, so a job can tell
    /// its submitter's own work from another caller's.
    submitters: Vec<(ThreadId, usize)>,

    /// External roots admitted through this group, bounded by its worker count.
    admitted_roots: usize,
}

impl State {
    /// Counts a placed call or job of `submitter` against the group.
    fn claim(&mut self, tick: u64, submitter: ThreadId) {
        self.last_used = tick;
        match self.submitters.iter_mut().find(|(id, _)| *id == submitter) {
            Some((_, count)) => *count += 1,
            None => self.submitters.push((submitter, 1)),
        }
    }

    /// Releases one claim of `submitter`, forgetting the thread once none remain.
    fn release(&mut self, submitter: ThreadId) {
        if let Some(position) = self.submitters.iter().position(|(id, _)| *id == submitter) {
            self.submitters[position].1 -= 1;
            if self.submitters[position].1 == 0 {
                self.submitters.swap_remove(position);
            }
        }
    }

    /// The number of tracked calls and jobs in flight on the group.
    fn in_flight(&self) -> usize {
        self.submitters.iter().map(|(_, count)| count).sum()
    }
}

/// One group of a strategy's workers, with its home and its load.
#[derive(Debug)]
pub(crate) struct Group {
    /// The number of workers in the group.
    width: usize,

    /// Whether the group can be homed and is preferred for Local work. It must be as wide as the
    /// first group and have more than one worker. Another group takes Local work only when no
    /// group qualifies, as in a pool of one worker.
    placeable: bool,

    /// Readers scan homes without locking every group. The homing and group
    /// locks order changes and claims. Domain IDs fit in u16, so u32::MAX is free.
    home: AtomicU32,

    /// The work in flight on the group.
    state: Mutex<State>,
}

impl Group {
    /// Creates an idle, unhomed group of `width` workers, where `full` is the width of the first
    /// group.
    const fn new(width: usize, full: usize) -> Self {
        Self {
            width,
            placeable: width > 1 && width == full,
            home: AtomicU32::new(u32::MAX),
            state: Mutex::new(State {
                last_used: 0,
                submitters: Vec::new(),
                admitted_roots: 0,
            }),
        }
    }

    fn home(&self) -> Option<u16> {
        u16::try_from(self.home.load(Ordering::Relaxed)).ok()
    }

    fn set_home(&self, home: Option<u16>) {
        self.home
            .store(home.map_or(u32::MAX, u32::from), Ordering::Relaxed);
    }

    /// Whether any thread, the caller included, has work registered on the group, for tests
    /// of lease accounting.
    #[cfg(test)]
    pub(crate) fn has_leases(&self) -> bool {
        !self.state.lock().submitters.is_empty()
    }

    /// Whether a thread other than the calling one has work in flight on the group.
    fn busy_with_others(&self) -> bool {
        let me = std::thread::current().id();
        self.state.lock().submitters.iter().any(|(id, _)| *id != me)
    }

    /// The number of workers in the group.
    pub(crate) const fn width(&self) -> usize {
        self.width
    }

    /// Whether the group can be homed and is preferred for Local work.
    pub(crate) const fn placeable(&self) -> bool {
        self.placeable
    }
}

/// Builds independent [`Rayon`] pools that coordinate worker placement.
///
/// On Linux with cache topology available, each pool joining or leaving triggers
/// a search for disjoint CPU sets. The split respects each creator's allowed CPUs
/// and established cache homes. If a new pool cannot fit, it uses the ordinary
/// placement of [`Rayon::new`] and existing pools keep their shares. When a pool
/// leaves, the others can reuse its CPUs. A lone pool always uses its own placement.
///
/// A pool waiting for a share can still take temporary homes. When it joins a
/// split, it keeps the homes that fit and releases the rest.
///
/// Workers apply requests after their start handlers return and their local queues drain.
/// A homed worker needs at least two CPUs and a floating worker needs one. Each worker
/// checks how many CPUs Linux granted. If both its preferred mask and the pool's share
/// fall short, it requests its startup mask and may overlap another pool.
#[derive(Default)]
pub struct RayonPools {
    #[cfg(target_os = "linux")]
    registry: Arc<Registry>,
}

impl RayonPools {
    /// Builds a strategy that can share CPUs with the other pools in this registry.
    /// Group widths and homes use logical CPUs. Pools that borrow the calling thread keep
    /// their own placement.
    pub fn build(&self, builder: ThreadPoolBuilder) -> Result<Rayon, ThreadPoolBuildError> {
        self.build_in(creator_affinity(), builder)
    }

    /// Builds a registered strategy with the given creator affinity.
    fn build_in(
        &self,
        affinity: Option<Affinity>,
        builder: ThreadPoolBuilder,
    ) -> Result<Rayon, ThreadPoolBuildError> {
        let groups = Groups::build_in(affinity, builder, Capacity::Cpus)?;
        let strategy = Rayon::with_groups(Arc::new(groups));
        #[cfg(target_os = "linux")]
        if strategy.groups.pool.current_thread_index().is_none() {
            self.register(&strategy.groups);
        }
        Ok(strategy)
    }

    #[cfg(target_os = "linux")]
    fn register(&self, groups: &Arc<Groups>) {
        if groups.affinity.is_none() {
            return;
        }

        debug_assert!(matches!(groups.capacity, Capacity::Cpus));
        groups.homing.lock().registry = Some(Arc::clone(&self.registry));
        self.registry.update(Some(Arc::downgrade(groups)));
    }
}

/// Each pool keeps the registry alive until its last strategy or job releases it.
#[cfg(target_os = "linux")]
#[derive(Default)]
struct Registry {
    pools: Mutex<Vec<Weak<Groups>>>,
}

#[cfg(target_os = "linux")]
impl Registry {
    fn update(&self, joining: Option<Weak<Groups>>) {
        // Drop these references after unlocking. Releasing the last one can reenter update.
        let mut live = Vec::new();
        let mut pools = self.pools.lock();
        pools.extend(joining);
        pools.retain(|pool| {
            let Some(groups) = pool.upgrade() else {
                return false;
            };
            live.push(groups);
            true
        });

        // Only the registry takes multiple homing locks. Hold each pool's lock
        // from the snapshot through publication of its new share and requests.
        let guards: Vec<_> = live.iter().map(|pool| pool.homing.lock()).collect();
        let mut plans: Vec<_> = live
            .iter()
            .zip(&guards)
            .map(|(pool, homing)| {
                let (topology, allowed) = pool
                    .affinity
                    .as_ref()
                    .expect("registered pools must have a CPU mask and cache topology");

                // Temporary homes guide calls but cannot block a split.
                let mut groups: Vec<_> = pool.placements().collect();
                if let Some(temporary) = &homing.temporary {
                    for &index in temporary {
                        groups[index].1 = None;
                    }
                }
                Allocation {
                    topology,
                    allowed,
                    groups,
                    share: homing.share,
                    reserved: CpuSet::empty(),
                }
            })
            .collect();

        // Keep temporary homes while the pool waits for a share. On recovery,
        // keep the ones that fit and let the others float within the new share.
        Allocation::split(&mut plans);
        for ((pool, mut homing), plan) in live.iter().zip(guards).zip(plans) {
            if live.len() > 1 && plan.share.is_none() {
                homing.temporary.get_or_insert_default();
            } else if let (Some(indices), Some(share)) = (homing.temporary.take(), &plan.share) {
                for index in indices {
                    let group = &pool.groups[index];
                    let home = group.home().expect("a temporary home must still be set");
                    let domain = &plan.topology.domains[usize::from(home)];
                    if Capacity::Cpus.in_domain(domain, share) < group.width {
                        let _state = group.state.lock();
                        group.set_home(None);
                    }
                }
            }

            // A new home queues its own request. Only a changed share needs another one.
            if homing.share != plan.share {
                homing.share = plan.share;
                pool.request_masks(&homing, None);
            }
        }
    }
}

#[derive(Default)]
struct Homing {
    #[cfg(target_os = "linux")]
    registry: Option<Arc<Registry>>,

    /// The CPUs assigned to this pool when several pools share a host.
    #[cfg(target_os = "linux")]
    share: Option<CpuSet>,

    /// Groups that took a home while this pool waited for a share.
    ///
    /// ```text
    /// waiting -> waiting   keep the list
    ///         -> shared    release homes outside the share, keep the rest
    ///         -> alone     keep all homes
    /// ```
    temporary: Option<Vec<usize>>,
}

#[cfg(target_os = "linux")]
impl Drop for Homing {
    fn drop(&mut self) {
        if let Some(registry) = &self.registry {
            registry.update(None);
        }
    }
}

/// The groups a strategy splits the workers of its pool into.
pub(crate) struct Groups {
    /// The strategy's pool.
    pool: ThreadPool,

    /// All of the pool's workers, partitioned into groups in pool order.
    groups: Box<[Group]>,

    /// Claim counter that orders the groups' `last_used` ticks. It starts at 1, so a
    /// claimed group is more recent than a group never claimed.
    ticks: AtomicU64,

    /// Orders mask requests and lets at most one group in this pool claim a given domain.
    homing: Mutex<Homing>,

    /// The topology and the building thread's CPU mask, when both are known.
    /// Even a pool with one CPU per cache can take a separate share.
    #[cfg(target_os = "linux")]
    affinity: Option<Affinity>,

    /// Capacity used for group sizing, homing and mask requests.
    #[cfg(target_os = "linux")]
    capacity: Capacity,

    /// Whether the host and creator mask allow groups to take cache homes.
    #[cfg(target_os = "linux")]
    can_home: bool,
}

impl std::fmt::Debug for Groups {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Groups")
            .field("pool", &self.pool)
            .field("groups", &self.groups)
            .finish_non_exhaustive()
    }
}

/// A claim by one call or job on a group, or on every group for a Wide claim, until the lease is
/// dropped. An unhomed group with tracked work in flight cannot acquire a home.
#[derive(Debug)]
pub(crate) enum Lease {
    /// A claim on a strategy's only group from a thread with no known domain. It records nothing,
    /// since there is no other group to pick and that thread cannot home this one.
    Untracked,

    /// A claim recorded in the state of every group it counts against.
    Tracked {
        /// The strategy's groups.
        groups: Arc<Groups>,

        /// The thread that made the claim.
        submitter: ThreadId,

        /// The leased group, or for a Wide claim the group its work is offered to first.
        index: usize,

        /// Whether the claim counts against every group.
        wide: bool,

        /// Whether the lease holds one of its group's root admissions.
        admitted: bool,
    },
}

impl Lease {
    /// A lease for a claim of `submitter` that the caller has already recorded in `groups`.
    fn tracked(groups: &Arc<Groups>, submitter: ThreadId, index: usize, wide: bool) -> Self {
        Self::Tracked {
            groups: Arc::clone(groups),
            submitter,
            index,
            wide,
            admitted: false,
        }
    }

    /// The leased group's index among the pool's groups.
    pub(crate) const fn group(&self) -> usize {
        match self {
            Self::Untracked => 0,
            Self::Tracked { index, .. } => *index,
        }
    }

    /// Extends this claim to every group while retaining its root admission, if any.
    pub(crate) fn into_wide(mut self) -> Self {
        if let Self::Tracked {
            groups,
            submitter,
            index,
            wide,
            ..
        } = &mut self
            && !*wide
        {
            let tick = groups.ticks.fetch_add(1, Ordering::Relaxed);
            for (other, group) in groups.groups.iter().enumerate() {
                let mut state = group.state.lock();
                if other == *index {
                    state.last_used = tick;
                } else {
                    state.claim(tick, *submitter);
                }
            }
            *wide = true;
        }
        self
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let Self::Tracked {
            groups,
            submitter,
            index,
            wide,
            admitted,
        } = self
        else {
            return;
        };
        let groups = &groups.groups;
        {
            let mut state = groups[*index].state.lock();
            if *admitted {
                assert!(state.admitted_roots > 0);
                state.admitted_roots -= 1;
            }
            state.release(*submitter);
        }
        if *wide {
            for (other, group) in groups.iter().enumerate() {
                if other != *index {
                    group.state.lock().release(*submitter);
                }
            }
        }
    }
}

impl Groups {
    /// Wraps the worker groups of `pool` without assigning homes to them.
    pub(crate) fn new(pool: ThreadPool) -> Self {
        let widths = pool.group_widths();
        let full = widths.first().copied().unwrap_or(0);
        let groups = widths
            .iter()
            .map(|&width| Group::new(width, full))
            .collect();
        Self {
            pool,
            groups,
            ticks: AtomicU64::new(1),
            homing: Mutex::default(),
            #[cfg(target_os = "linux")]
            affinity: None,
            #[cfg(target_os = "linux")]
            capacity: Capacity::Cores,
            #[cfg(target_os = "linux")]
            can_home: false,
        }
    }

    /// Builds an independent strategy whose groups are sized by physical cores.
    pub(crate) fn build(builder: ThreadPoolBuilder) -> Result<Self, ThreadPoolBuildError> {
        Self::build_in(creator_affinity(), builder, Capacity::Cores)
    }

    /// Chooses fixed homes for an exact partition, or sizes groups from the widest domain.
    /// An independent pool filling every allowed logical CPU also gets the exact CPU partition.
    #[cfg(target_os = "linux")]
    fn layout(
        topology: &Topology,
        allowed: &CpuSet,
        workers: usize,
        mut capacity: Capacity,
    ) -> Layout {
        let partition = topology.partition(allowed, workers, capacity).or_else(|| {
            if matches!(capacity, Capacity::Cpus) {
                return None;
            }
            let exact = topology.partition(allowed, workers, Capacity::Cpus)?;
            capacity = Capacity::Cpus;
            Some(exact)
        });
        let width = partition
            .as_ref()
            .map(|partition| partition.width)
            .or_else(|| Self::group_width(topology, allowed, capacity));
        Layout { capacity, width, partition }
    }

    /// Uses the widest allowed domain, leaving one worker of slack in a wide domain.
    /// Homes require at least two units of capacity and a host with multiple caches.
    #[cfg(target_os = "linux")]
    fn group_width(topology: &Topology, allowed: &CpuSet, capacity: Capacity) -> Option<usize> {
        if topology.domains.len() < 2 {
            return None;
        }
        let widest = topology
            .domains
            .iter()
            .map(|domain| capacity.in_domain(domain, allowed))
            .max()?;
        let width = if widest >= SLACK_FROM {
            widest - 1
        } else {
            widest
        };
        (width > 1).then_some(width)
    }

    /// Builds a pool with the supplied creator affinity, when available.
    fn build_in(
        affinity: Option<Affinity>,
        mut builder: ThreadPoolBuilder,
        capacity: Capacity,
    ) -> Result<Self, ThreadPoolBuildError> {
        // The registry caps the worker count the same way, so the groups cover every worker.
        let parallelism = builder
            .get_num_threads()
            .clamp(1, crate::rayon::THREADS_MAX);

        #[cfg(target_os = "linux")]
        let Layout { capacity, width, partition } = affinity.map_or(
            Layout { capacity, width: None, partition: None },
            |(topology, allowed)| Self::layout(topology, &allowed, parallelism, capacity),
        );
        #[cfg(target_os = "linux")]
        let (can_home, width) = (width.is_some(), width.unwrap_or(parallelism));
        #[cfg(not(target_os = "linux"))]
        let width = {
            let _ = (affinity, capacity);
            parallelism
        };
        let width = width.clamp(1, parallelism);
        builder = builder.group_width(width);
        if !builder.has_thread_name() {
            builder =
                builder.thread_name(|worker| format!("group{}-{}", worker.group, worker.offset));
        }
        #[cfg(target_os = "linux")]
        if let Some((topology, _)) = affinity {
            // The builder's start handler sets any additional worker restrictions first.
            let masks: Option<Box<[CpuSet]>> = partition
                .as_ref()
                .map(|partition| partition.homes.iter().map(|&(_, mask)| mask).collect());
            let start_handler = builder.take_start_handler();
            builder = builder.start_handler(move |worker| {
                if let Some(start_handler) = &start_handler {
                    start_handler(worker);
                }
                start_mask(topology, capacity, masks.as_ref().map(|masks| masks[worker.group]));
            });
        }
        let groups = Self::new(Arc::new(builder.build()?));

        // Fixed homes are recorded before any call can look for a home.
        #[cfg(target_os = "linux")]
        let groups = {
            if let Some(partition) = &partition {
                for (group, &(home, _)) in groups.groups.iter().zip(partition.homes.iter()) {
                    group.set_home(Some(home));
                }
            }
            Self {
                affinity,
                capacity,
                can_home,
                ..groups
            }
        };
        Ok(groups)
    }

    /// Assigns `domain` to the calling thread for the group logic, in place of the domain the
    /// kernel reports.
    #[cfg(test)]
    pub(crate) fn fake_domain(domain: Option<u16>) {
        FAKE_DOMAIN.with(|cell| cell.set(domain));
    }

    /// All of the pool's workers, partitioned into groups in pool order.
    pub(crate) fn groups(&self) -> &[Group] {
        &self.groups
    }

    /// The strategy's pool.
    pub(crate) const fn pool(&self) -> &ThreadPool {
        &self.pool
    }

    /// The calling thread's domain, or `None` when homing is disabled or the domain is unknown.
    #[allow(
        clippy::missing_const_for_fn,
        reason = "const only where no topology exists"
    )]
    fn current_domain(&self) -> Option<u16> {
        #[cfg(test)]
        if let Some(domain) = FAKE_DOMAIN.with(|cell| cell.get()) {
            return Some(domain);
        }
        #[cfg(target_os = "linux")]
        {
            self.affinity
                .as_ref()
                .filter(|_| self.can_home)?
                .0
                .current_domain()
        }
        #[cfg(not(target_os = "linux"))]
        {
            None
        }
    }

    /// Claims a group for a Local call from the calling thread. The call takes the group homed in
    /// the thread's domain, or homes the first idle, unhomed group that can take Local work. A new
    /// home requires enough capacity for every worker in the group. Returns `None` when the
    /// thread's domain is unknown or no group can serve it.
    pub(crate) fn local(self: &Arc<Self>) -> Option<Lease> {
        let domain = self.current_domain()?;
        self.local_in(domain)
    }

    /// [`Self::local`] for a caller in `domain`.
    fn local_in(self: &Arc<Self>, domain: u16) -> Option<Lease> {
        let submitter = std::thread::current().id();

        // A split can release a temporary home between the scan and the claim.
        // Check again under the same lock that protects that transition.
        let claim_home = || {
            for (index, group) in self.groups.iter().enumerate() {
                if group.home() != Some(domain) {
                    continue;
                }
                let mut state = group.state.lock();
                if group.home() != Some(domain) {
                    continue;
                }
                let tick = self.ticks.fetch_add(1, Ordering::Relaxed);
                state.claim(tick, submitter);
                return Some(Lease::tracked(self, submitter, index, false));
            }
            None
        };
        if let Some(lease) = claim_home() {
            return Some(lease);
        }
        #[cfg(test)]
        if let Some(pause) = HOMING_SCAN_PAUSE.take() {
            pause();
        }

        // A domain too small before a split cannot gain CPUs during one.
        #[cfg(target_os = "linux")]
        if let Some((topology, allowed)) = &self.affinity
            && self.capacity.in_domain(&topology.domains[usize::from(domain)], allowed)
                < self.groups[0].width
        {
            return None;
        }

        // If every full group has a home, check for one assigned during the scan.
        if !self
            .groups
            .iter()
            .any(|group| group.placeable() && group.home().is_none())
        {
            return claim_home();
        }

        // A concurrent creator may assign this domain before the lock is acquired.
        let mut homing = self.homing.lock();
        if let Some(lease) = claim_home() {
            return Some(lease);
        }

        // Another pool may have claimed part or all of the caller's domain.
        #[cfg(target_os = "linux")]
        if let Some((topology, _)) = &self.affinity
            && let Some(share) = &homing.share
            && self.capacity.in_domain(&topology.domains[usize::from(domain)], share)
                < self.groups[0].width
        {
            return None;
        }
        let tick = self.ticks.fetch_add(1, Ordering::Relaxed);

        // Home the first idle, unhomed placeable group and queue its mask requests before releasing
        // the homing lock. Each worker applies them after its own deques drain, so a worker that is
        // already searching may take Local work before its new mask applies.
        for (index, group) in self
            .groups
            .iter()
            .enumerate()
            .filter(|(_, group)| group.placeable())
        {
            let mut state = group.state.lock();
            if group.home().is_some() || !state.submitters.is_empty() {
                continue;
            }
            if let Some(temporary) = &mut homing.temporary {
                temporary.push(index);
            }
            group.set_home(Some(domain));
            state.claim(tick, submitter);
            let lease = Lease::tracked(self, submitter, index, false);
            drop(state);
            self.request_masks(&homing, Some(index));
            return Some(lease);
        }
        None
    }

    #[cfg(target_os = "linux")]
    fn placements(&self) -> impl Iterator<Item = (usize, Option<u16>)> + '_ {
        self.groups.iter().map(|group| (group.width, group.home()))
    }

    /// Queues requests for a new home and floating workers, or for every worker on a split.
    /// The homing lock orders broadcasts. Workers apply them as their own deques drain.
    #[allow(
        clippy::missing_const_for_fn,
        reason = "const only where no topology exists"
    )]
    fn request_masks(&self, homing: &Homing, group: Option<usize>) {
        #[cfg(target_os = "linux")]
        if let Some((topology, allowed)) = self.affinity {
            let capacity = self.capacity;
            let (homes, floating) = topology.reservations(
                homing.share.as_ref().unwrap_or(&allowed),
                self.placements(),
                capacity,
            );

            // A new home changes only its group's mask and the CPUs left for floating workers.
            let share = homing.share;
            let width = self.groups[0].width;
            self.pool.spawn_broadcast(move |context| {
                let index = context.index() / width;
                let home = homes[index];
                if group.is_none_or(|new| index == new) || home.is_none() {
                    let (preferred, minimum) = home.map_or((floating, 1), |home| (Some(home), 2));
                    apply_mask(topology, capacity, preferred, minimum, share);
                }
            });
        }
        let _ = (homing, group);
    }

    /// Claims every group for a call that may run on any of them. The lease names the group homed
    /// in the calling thread's domain, or the first group, so the caller can offer its work there
    /// first. Any worker may take the call's work. A tracked lease counts it on every group until
    /// the call finishes.
    pub(crate) fn wide(self: &Arc<Self>) -> Lease {
        let domain = self.current_domain();
        if !self.must_track(|| domain) {
            return Lease::Untracked;
        }
        let home = domain.and_then(|domain| {
            self.groups
                .iter()
                .position(|group| group.home() == Some(domain))
        });
        let submitter = std::thread::current().id();
        let tick = self.ticks.fetch_add(1, Ordering::Relaxed);
        for group in &self.groups {
            group.state.lock().claim(tick, submitter);
        }
        Lease::tracked(self, submitter, home.unwrap_or(0), true)
    }

    /// Claims an existing placement's group without changing its home.
    pub(crate) fn lease(self: &Arc<Self>, index: usize) -> Lease {
        if !self.must_track(|| self.current_domain()) {
            return Lease::Untracked;
        }
        let submitter = std::thread::current().id();
        let tick = self.ticks.fetch_add(1, Ordering::Relaxed);
        self.groups[index].state.lock().claim(tick, submitter);
        Lease::tracked(self, submitter, index, false)
    }

    /// Claims a group for a caller without a usable home, preferring groups that can take Local
    /// work, then fewer calls and jobs in flight to limit contention, then the least recent claim.
    /// Recency steers fallback work away from groups whose callers were recently active.
    pub(crate) fn least_loaded(self: &Arc<Self>) -> Lease {
        if self.groups.len() == 1 {
            return self.lease(0);
        }
        let index = (0..self.groups.len())
            .min_by_key(|&index| {
                let group = &self.groups[index];
                let state = group.state.lock();
                (!group.placeable(), state.in_flight(), state.last_used)
            })
            .expect("a strategy must have at least one group");
        self.lease(index)
    }

    /// Whether a claim must be tracked. A claim is tracked when the strategy has several groups or
    /// the claiming thread's domain is known. `domain` is only called when there is one group.
    fn must_track(&self, domain: impl FnOnce() -> Option<u16>) -> bool {
        self.groups.len() > 1 || domain().is_some()
    }

    /// Requests placement in the home domain of `group`, within the caller's current mask. A
    /// successful change returns a guard that requests the original mask on drop. Workers of any
    /// `ThreadPool` and callers already in the home domain keep their masks.
    ///
    /// Threads created by the caller while the guard is held inherit its current mask and may
    /// remain restricted after the guard drops. The restored mask is written explicitly, so the
    /// caller keeps the limits described under Platform limits in the [module docs](self).
    #[cfg(target_os = "linux")]
    pub(crate) fn nudge(&self, group: usize) -> Option<Restore> {
        if crate::rayon::current_thread_index().is_some() {
            return None;
        }
        let (topology, _) = self.affinity.as_ref()?;
        let home = self.groups[group].home()?;
        if self.current_domain() == Some(home) {
            return None;
        }
        let original = thread_affinity()?;
        let (mask, count) = topology.domains[usize::from(home)].within(&original);
        if count == 0 || !set_thread_affinity(&mask) {
            return None;
        }
        Some(Restore(original))
    }

    /// Never moves the caller where no topology exists.
    #[cfg(not(target_os = "linux"))]
    pub(crate) const fn nudge(&self, group: usize) -> Option<Restore> {
        let _ = group;
        None
    }

    /// Claims an external root's preferred wakeup group and reports whether it may learn
    /// descendant placement. The root prefers its submitter's home unless another thread,
    /// including a worker, holds a lease there. Without a usable home, it homes an idle unhomed
    /// group or takes the least loaded group.
    ///
    /// Every root enters the shared Wide queue and may start on any worker. A group admits at most
    /// one root per worker. Excess roots execute Wide. Admission lasts until the job drops its
    /// lease, independently of its descendants' claims. A single-group pool admits every root.
    pub(crate) fn root(self: &Arc<Self>) -> (Lease, bool) {
        let mut lease = self
            .current_domain()
            .and_then(|domain| {
                let home = self
                    .groups
                    .iter()
                    .position(|group| group.home() == Some(domain));
                if home.is_some_and(|index| self.groups[index].busy_with_others()) {
                    None
                } else {
                    self.local_in(domain)
                }
            })
            .unwrap_or_else(|| self.least_loaded());
        if self.groups.len() == 1 {
            return (lease, true);
        }
        let Lease::Tracked {
            index, admitted, ..
        } = &mut lease
        else {
            unreachable!("a strategy with several groups must track every claim");
        };
        let group = &self.groups[*index];
        let mut state = group.state.lock();
        if state.admitted_roots == group.width {
            return (lease, false);
        }
        assert!(state.admitted_roots < group.width);
        state.admitted_roots += 1;
        *admitted = true;
        (lease, true)
    }

    /// One line per group: width, home, and in-flight count.
    #[cfg(test)]
    pub(crate) fn describe(&self) -> String {
        self.groups
            .iter()
            .enumerate()
            .map(|(index, group)| {
                let state = group.state.lock();
                format!(
                    "group {index}: width {} home {:?} in_flight {}",
                    group.width,
                    group.home(),
                    state.in_flight(),
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}

#[cfg(test)]
#[commonware_macros::test_group("miri")]
mod tests {
    use super::*;
    use commonware_utils::NZUsize;

    /// Groups of `widths` workers in one pool that tests can home through fake domains. Every
    /// width but the last must equal the first.
    fn synthetic(widths: &[usize]) -> Arc<Groups> {
        let pool = crate::rayon::ThreadPoolBuilder::new(NZUsize!(widths.iter().sum()))
            .group_width(widths[0])
            .build()
            .unwrap();
        assert_eq!(pool.group_widths(), widths);
        Arc::new(Groups::new(Arc::new(pool)))
    }

    /// The group a lease holds.
    fn leased<'a>(groups: &'a Groups, lease: &Lease) -> &'a Group {
        &groups.groups()[lease.group()]
    }

    /// The groups of a five-worker build account for all five workers. Without usable homing, all
    /// workers belong to one group.
    #[test]
    fn build_accounts_for_all_workers() {
        let groups = Groups::build(ThreadPoolBuilder::new(NZUsize!(5))).unwrap();
        assert_eq!(groups.pool().current_num_threads(), 5);
        let widths: Vec<usize> = groups.groups().iter().map(Group::width).collect();
        assert_eq!(widths.iter().sum::<usize>(), 5);

        // A host without domains to home groups in gets one group of every thread.
        #[cfg(target_os = "linux")]
        let homing = groups.can_home;
        #[cfg(not(target_os = "linux"))]
        let homing = false;
        if !homing {
            assert_eq!(widths, vec![5]);
        }
    }

    /// The first Local call from a domain homes an idle group there, a second call from the same
    /// domain reuses it while the first is in flight, and both leases release their claims.
    #[test]
    fn local_homes_and_reuses_idle_group() {
        let groups = synthetic(&[2, 2]);
        Groups::fake_domain(Some(1));

        // The first call homes a group and claims it.
        let lease = groups.local().expect("an idle group must be homed");
        assert_eq!(leased(&groups, &lease).home(), Some(1));
        assert_eq!(leased(&groups, &lease).state.lock().in_flight(), 1);

        // A second call from the same domain joins the homed group.
        let again = groups
            .local()
            .expect("the homed group must be reused while busy");
        assert_eq!(again.group(), lease.group());
        assert_eq!(leased(&groups, &lease).state.lock().in_flight(), 2);

        // Both claims are released.
        drop(again);
        drop(lease);
        assert_eq!(groups.groups()[0].state.lock().in_flight(), 0);
        Groups::fake_domain(None);
    }

    /// Each group keeps its first home after its work finishes, so a caller from a third domain
    /// gets no home group and its job falls back to the least loaded group.
    #[test]
    fn local_keeps_home_after_work_finishes() {
        let groups = synthetic(&[2, 2]);

        // Calls from domains 0 and 1 home the two groups.
        Groups::fake_domain(Some(0));
        let a = groups.local().unwrap();
        Groups::fake_domain(Some(1));
        let b = groups.local().unwrap();
        assert_ne!(a.group(), b.group());

        // A third domain has no home, even after the existing groups become idle.
        Groups::fake_domain(Some(2));
        assert!(groups.local().is_none());
        drop(a);
        assert!(groups.local().is_none());

        // The third domain's job falls back to the idle group, and every home survives once all
        // work finishes.
        let (fallback, admitted) = groups.root();
        assert!(admitted);
        assert_eq!(fallback.group(), 0);
        assert_eq!(leased(&groups, &b).home(), Some(1));
        drop((fallback, b));
        assert!(groups.local().is_none());
        for (group, home) in groups.groups().iter().zip([0, 1]) {
            assert_eq!(group.home(), Some(home));
            assert_eq!(group.state.lock().in_flight(), 0);
        }
        Groups::fake_domain(None);
    }

    /// Homes fixed at build never move. A caller in a domain without a group gets no home group,
    /// and its job takes the least loaded group, even while every group is idle.
    #[test]
    fn fixed_homes_never_move() {
        let groups = synthetic(&[2, 2]);

        // Fix the homes as a build-time partition does.
        for (group, home) in groups.groups.iter().zip([0, 1]) {
            group.set_home(Some(home));
        }

        // A domain without a group gets no home, and its job leaves the homes in place.
        Groups::fake_domain(Some(2));
        assert!(groups.local().is_none());
        let (lease, admitted) = groups.root();
        assert!(admitted);
        drop(lease);
        for (group, home) in groups.groups().iter().zip([0, 1]) {
            assert_eq!(group.home(), Some(home));
        }

        // A domain with a fixed home gets its group.
        Groups::fake_domain(Some(1));
        assert_eq!(groups.local().unwrap().group(), 1);
        Groups::fake_domain(None);
    }

    /// An unhomed group with work in flight takes no home until that work finishes.
    #[test]
    fn local_homes_only_idle_groups() {
        let groups = synthetic(&[2, 2]);

        // Group 0 takes a home, and a Wide call keeps group 1 busy while domain 1 looks for one.
        Groups::fake_domain(Some(0));
        drop(groups.local().unwrap());
        let work = groups.wide();
        Groups::fake_domain(Some(1));
        assert!(groups.local().is_none());
        assert_eq!(groups.groups()[1].home(), None);
        assert_eq!(groups.groups()[1].state.lock().in_flight(), 1);

        // Once the Wide call finishes, domain 1 homes group 1.
        drop(work);
        let lease = groups.local().unwrap();
        assert_eq!(lease.group(), 1);
        assert_eq!(groups.groups()[0].home(), Some(0));
        assert_eq!(leased(&groups, &lease).home(), Some(1));
        drop(lease);
        Groups::fake_domain(None);
    }

    /// Callers in one domain that look for a group at the same time share one home group.
    #[test]
    fn local_concurrent_callers_share_home() {
        let groups = synthetic(&[2, 2]);
        let started = std::sync::Barrier::new(3);
        let caller = || {
            Groups::fake_domain(Some(0));
            started.wait();
            groups.local().unwrap()
        };

        // Holding the first group's state lock stalls the first creator inside the homing
        // section, and the sleep gives the other caller time to miss the fast path and queue on
        // the homing lock before any home exists.
        let held = groups.groups()[0].state.lock();
        let leases = std::thread::scope(|scope| {
            let first = scope.spawn(caller);
            let second = scope.spawn(caller);
            started.wait();
            std::thread::sleep(std::time::Duration::from_millis(10));
            drop(held);
            [first.join().unwrap(), second.join().unwrap()]
        });
        assert_eq!(
            leases[0].group(),
            leases[1].group(),
            "both callers must share one group"
        );
        let homes = groups
            .groups()
            .iter()
            .filter(|group| group.home() == Some(0))
            .count();
        assert_eq!(homes, 1, "the domain must have one home group");
    }

    /// A caller whose domain gets the last home while its scan is under way claims that home,
    /// whether it looks for a group directly or through a root.
    #[test]
    fn local_claims_home_set_during_scan() {
        for root in [false, true] {
            let groups = synthetic(&[2, 2]);
            Groups::fake_domain(Some(0));
            drop(groups.local().unwrap());

            // The caller pauses after its first home lookup misses, and resumes once the test has
            // homed the last unhomed group in the caller's domain. The channels live in the scope,
            // so a setup failure drops the sender and releases the paused caller.
            let caller = std::thread::scope(|scope| {
                let (paused_tx, paused_rx) = std::sync::mpsc::channel();
                let (resume_tx, resume_rx) = std::sync::mpsc::channel::<()>();
                let caller = scope.spawn(|| {
                    Groups::fake_domain(Some(1));
                    HOMING_SCAN_PAUSE.set(Some(Box::new(move || {
                        paused_tx.send(()).unwrap();
                        resume_rx.recv().unwrap();
                    })));
                    if root {
                        Some(groups.root().0.group())
                    } else {
                        groups.local().map(|lease| lease.group())
                    }
                });
                paused_rx.recv().unwrap();
                Groups::fake_domain(Some(1));
                let last_home = groups.local().unwrap();
                assert_eq!(last_home.group(), 1);
                drop(last_home);
                resume_tx.send(()).unwrap();
                caller.join().unwrap()
            });
            Groups::fake_domain(None);
            assert_eq!(
                caller,
                Some(1),
                "the caller must claim the home set during its scan"
            );
        }
    }

    /// A Wide claim counts against every group and names the group homed in the caller's domain, or
    /// the first group when the domain has no home, as the one to offer the work first.
    #[test]
    fn wide_claims_groups_and_prefers_home() {
        let groups = synthetic(&[2, 2, 2]);

        // Home the first group elsewhere, so the caller's home is not the group that a
        // home-less order would list first anyway.
        Groups::fake_domain(Some(2));
        drop(groups.local().unwrap());

        // The caller's own Local call homes the second group in its domain.
        Groups::fake_domain(Some(0));
        let local = groups.local().unwrap();
        let homed = local.group();
        assert_eq!(homed, 1);

        // A Wide claim from that domain counts once against every group and names the home first.
        let wide = groups.wide();
        assert!(
            groups
                .groups()
                .iter()
                .enumerate()
                .all(|(index, group)| group.state.lock().in_flight()
                    == 1 + usize::from(index == homed)),
            "a wide claim must count against every group"
        );
        assert_eq!(
            wide.group(),
            homed,
            "the caller's home group must be offered the work first"
        );

        // A domain without a home is offered the first group.
        Groups::fake_domain(Some(1));
        let elsewhere = groups.wide();
        assert_eq!(
            elsewhere.group(),
            0,
            "without a home group the first group must be offered the work"
        );

        // Every claim is released.
        drop(elsewhere);
        drop(wide);
        drop(local);
        assert!(
            groups
                .groups()
                .iter()
                .all(|g| g.state.lock().in_flight() == 0)
        );
        Groups::fake_domain(None);
    }

    /// A root prefers waking its submitter's home group while it has only that submitter's
    /// work. Another caller's work redirects the wakeup preference to a different group.
    #[test]
    fn root_avoids_home_leased_by_others() {
        let groups = synthetic(&[2, 2]);

        // The submitter's own Local call keeps its root's wakeup preference at home.
        Groups::fake_domain(Some(0));
        let own = groups.local().unwrap();
        let home = own.group();
        let (job, _) = groups.root();
        assert_eq!(
            job.group(),
            home,
            "the submitter's own work must keep the wakeup preference at home"
        );
        drop(job);

        // Another thread in the same domain finds the home group occupied by this thread's work,
        // so its root prefers waking another group. It then leaves a Local call on its home.
        let other = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    Groups::fake_domain(Some(0));
                    let (away, _) = groups.root();
                    assert_ne!(
                        away.group(),
                        home,
                        "another caller's work must redirect the wakeup preference"
                    );
                    drop(away);
                    let lease = groups.local().unwrap();
                    assert_eq!(lease.group(), home);
                    lease
                })
                .join()
                .unwrap()
        });

        // The other thread's Local call redirects this thread's root until it finishes.
        let (job, _) = groups.root();
        assert_ne!(
            job.group(),
            home,
            "the other caller's work must redirect this wakeup preference"
        );
        drop(job);
        drop(other);
        let (job, _) = groups.root();
        assert_eq!(
            job.group(),
            home,
            "the wakeup preference must return home once the other work drains"
        );
        drop(job);
        drop(own);
        assert!(
            groups
                .groups()
                .iter()
                .all(|g| g.state.lock().in_flight() == 0)
        );
        Groups::fake_domain(None);
    }

    /// Without a home group a job homes an idle group like a Local call, and without a known
    /// domain it takes the least loaded group.
    #[test]
    fn root_homes_or_takes_least_loaded() {
        let groups = synthetic(&[2, 2]);

        // A job from domain 1 homes an idle group there.
        Groups::fake_domain(Some(1));
        let (job, _) = groups.root();
        assert_eq!(leased(&groups, &job).home(), Some(1));

        // A job without a known domain takes the other, idle group.
        Groups::fake_domain(None);
        let busy_index = job.group();
        let (other, _) = groups.root();
        assert_ne!(
            other.group(),
            busy_index,
            "an unknown domain must take the idle group"
        );
        drop(other);
        drop(job);
    }

    /// Widening a root counts as a fresh claim on its own group too, so a later caller without a
    /// home finds every group equally recent and falls back to the first.
    #[test]
    fn root_widening_refreshes_group_recency() {
        let groups = synthetic(&[2, 2]);

        // Home group 0 in domain 0 and group 1 in domain 1.
        Groups::fake_domain(Some(0));
        drop(groups.local().unwrap());
        Groups::fake_domain(Some(1));
        drop(groups.local().unwrap());

        // A root from domain 1 takes group 1, and widening it claims every group at one tick.
        let (root, admitted) = groups.root();
        assert!(admitted);
        assert_eq!(root.group(), 1);
        drop(root.into_wide());
        Groups::fake_domain(None);

        // Both groups carry the widening's tick, so the tie goes to the first group.
        assert_eq!(groups.least_loaded().group(), 0);
    }

    /// Only external roots use up a group's admissions. Descendant leases and Wide calls leave
    /// them free, and a root's admission ends when its own lease drops.
    #[test]
    fn root_admission_excludes_placement_claims() {
        let groups = synthetic(&[2, 2]);

        // A widened root keeps its admission on group 0 and claims every group.
        Groups::fake_domain(Some(0));
        let (first, admitted) = groups.root();
        assert!(admitted);
        let first = first.into_wide();
        assert_eq!(groups.groups[0].state.lock().admitted_roots, 1);
        for group in &groups.groups {
            assert_eq!(group.state.lock().in_flight(), 1);
        }

        // Descendant leases and Wide calls claim groups without occupying root admissions, and
        // widening an overflowing root takes no admission.
        let child_claims: Vec<_> = (0..3).map(|_| groups.lease(0)).collect();
        let wide_call = groups.wide();
        let (second, admitted) = groups.root();
        assert!(admitted);
        let (overflow, admitted) = groups.root();
        assert!(!admitted);
        assert_eq!(groups.groups[0].state.lock().admitted_roots, 2);
        drop(overflow.into_wide());
        assert_eq!(groups.groups[0].state.lock().admitted_roots, 2);

        // A dropped root frees its admission for a replacement, and the admissions end with their
        // roots while the other claims remain.
        drop(first);
        let (replacement, admitted) = groups.root();
        assert!(admitted);
        assert_eq!(replacement.group(), 0);
        drop(second);
        drop(replacement);
        assert_eq!(groups.groups[0].state.lock().admitted_roots, 0);
        assert!(groups.groups[0].state.lock().in_flight() > 0);

        // Releasing the remaining claims leaves every group idle.
        drop(child_claims);
        drop(wide_call);
        for group in &groups.groups {
            let state = group.state.lock();
            assert_eq!(state.admitted_roots, 0);
            assert_eq!(state.in_flight(), 0);
        }
        Groups::fake_domain(None);
    }

    /// Each group admits at most one concurrent root per worker, and its admission counter matches
    /// the admitted leases. Dropping the leases releases both admissions and claims.
    #[test]
    fn root_admission_stays_within_group_width() {
        let groups = synthetic(&[2, 2]);
        let ready = std::sync::Barrier::new(8);

        // Eight roots from eight threads race for two groups of two workers.
        let roots = std::thread::scope(|scope| {
            let callers: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        ready.wait();
                        groups.root()
                    })
                })
                .collect();
            callers
                .into_iter()
                .map(|caller| caller.join().unwrap())
                .collect::<Vec<_>>()
        });

        // Some roots overflow, and each group admitted no more than its width.
        assert!(roots.iter().any(|(_, admitted)| !admitted));
        for (index, group) in groups.groups.iter().enumerate() {
            let admitted = roots
                .iter()
                .filter(|(lease, admitted)| *admitted && lease.group() == index)
                .count();
            assert!(admitted <= group.width);
            assert_eq!(group.state.lock().admitted_roots, admitted);
        }

        // Dropping the leases releases the admissions and the claims.
        drop(roots);
        for group in &groups.groups {
            let state = group.state.lock();
            assert_eq!(state.admitted_roots, 0);
            assert_eq!(state.in_flight(), 0);
        }
    }

    /// A pool with one group admits every root without counting admissions, and the claims of
    /// roots from a known domain are released with their leases.
    #[test]
    fn single_group_admits_all_roots() {
        let groups = synthetic(&[2]);
        Groups::fake_domain(Some(0));
        let roots: Vec<_> = (0..8).map(|_| groups.root()).collect();
        assert!(roots.iter().all(|(_, admitted)| *admitted));
        assert_eq!(groups.groups[0].state.lock().admitted_roots, 0);
        assert_eq!(groups.groups[0].state.lock().in_flight(), 8);
        drop(roots);
        assert_eq!(groups.groups[0].state.lock().in_flight(), 0);
        Groups::fake_domain(None);
    }

    /// Claims on a strategy's only group are tracked only when the calling thread's domain is
    /// known. Claims from a thread without one leave the group idle, so a caller with a domain can
    /// still home it.
    #[test]
    fn single_group_tracks_only_known_domains() {
        let groups = synthetic(&[2]);

        // No kind of claim from a thread without a domain is tracked.
        Groups::fake_domain(None);
        let untracked = [
            groups.wide(),
            groups.lease(0),
            groups.least_loaded(),
            groups.root().0.into_wide(),
        ];
        assert!(!groups.groups[0].has_leases());

        // Claims from callers with a known domain are tracked. The first caller homes the group,
        // and one from another domain falls back to it.
        Groups::fake_domain(Some(0));
        let local = groups.local().expect("the idle group must take a home");
        let wide = groups.wide();
        Groups::fake_domain(Some(1));
        let fallback = groups.least_loaded();
        assert_eq!(groups.groups[0].state.lock().in_flight(), 3);

        // Dropping the untracked leases releases none of the tracked claims.
        drop(untracked);
        assert_eq!(groups.groups[0].state.lock().in_flight(), 3);

        // Dropping the tracked leases leaves the group idle.
        drop((local, wide, fallback));
        assert!(!groups.groups[0].has_leases());
        Groups::fake_domain(None);
    }

    /// A group narrower than the first is never homed or leased for Local work, while a call on
    /// the whole pool still leases it.
    #[test]
    fn narrow_group_takes_only_wide_calls() {
        for widths in [&[2, 1][..], &[3, 2][..]] {
            let groups = synthetic(widths);

            // Domain 0 homes the full group.
            Groups::fake_domain(Some(0));
            let held = groups.local().expect("the full group must be homed");
            assert_eq!(held.group(), 0);

            // With the full group busy, another domain gets no home group, and neither
            // `least_loaded` nor a job picks the narrower group. A Wide call still leases both.
            Groups::fake_domain(Some(1));
            assert!(groups.local().is_none());
            assert_eq!(groups.least_loaded().group(), 0);
            assert_eq!(groups.root().0.group(), 0);
            let wide = groups.wide();
            assert!(
                groups
                    .groups()
                    .iter()
                    .all(|group| group.state.lock().in_flight() >= 1)
            );
            drop(wide);
            drop(held);

            // With every group idle, the narrower group still takes no home or job.
            assert!(groups.local().is_none());
            assert_eq!(groups.root().0.group(), 0);
            Groups::fake_domain(Some(0));
            assert_eq!(groups.local().unwrap().group(), 0);
            Groups::fake_domain(None);
            assert_eq!(groups.groups()[1].home(), None);
        }
    }

    #[cfg(target_os = "linux")]
    mod linux {
        use super::*;
        use crate::Strategy as _;
        use std::{sync::mpsc, time::Duration};

        /// A mask allowing exactly `cpus`.
        fn cpu_set(cpus: impl IntoIterator<Item = usize>) -> CpuSet {
            let mut mask = CpuSet::empty();
            for cpu in cpus {
                mask.set(cpu);
            }
            mask
        }

        struct Sysfs(std::path::PathBuf);

        impl Sysfs {
            fn new() -> Self {
                static NEXT: AtomicU64 = AtomicU64::new(0);
                let root = std::env::temp_dir().join(format!(
                    "commonware-parallel-sysfs-{}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed),
                ));
                std::fs::create_dir(&root).unwrap();
                Self(root)
            }

            fn write(&self, path: &str, contents: &str) {
                let path = self.0.join(path);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, contents).unwrap();
            }

            fn leaf(&self, cpu: usize, index: usize, kind: &str, level: usize, list: Option<&str>) {
                let path = format!("cpu{cpu}/cache/index{index}");
                self.write(&format!("{path}/type"), kind);
                self.write(&format!("{path}/level"), &level.to_string());
                if let Some(list) = list {
                    self.write(&format!("{path}/shared_cpu_list"), list);
                }
            }

            fn cpu(&self, cpu: usize, llc: &str, siblings: &str) {
                self.leaf(cpu, 0, "Unified", 3, Some(llc));
                self.write(&format!("cpu{cpu}/topology/core_cpus_list"), siblings);
            }

            fn read(&self) -> Topology {
                Topology::from_sysfs(&self.0).unwrap()
            }
        }

        impl Drop for Sysfs {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        #[test]
        #[cfg_attr(miri, ignore)]
        fn sysfs_smt_host_partitions_by_core() {
            let sysfs = Sysfs::new();
            for cpu in 0..32 {
                let core = cpu % 16;
                let llc = if core < 8 { "0-7,16-23" } else { "8-15,24-31" };
                sysfs.cpu(cpu, llc, &format!("{core},{}", core + 16));
            }
            std::fs::rename(
                sysfs.0.join("cpu0/topology/core_cpus_list"),
                sysfs.0.join("cpu0/topology/thread_siblings_list"),
            )
            .unwrap();
            let topology = Box::leak(Box::new(sysfs.read()));
            let allowed = cpu_set(0..32);
            let partition = topology.partition(&allowed, 16, Capacity::Cores).unwrap();
            assert_eq!(partition.width, 8);
            for (cpu, expected) in [
                (0, cpu_set((0..8).chain(16..24))),
                (8, cpu_set((8..16).chain(24..32))),
            ] {
                let index = topology.domain_of(cpu).unwrap();
                assert!(partition.homes[usize::from(index)].1 == expected, "CPU {cpu}");
            }
            assert_eq!(Groups::group_width(topology, &allowed, Capacity::Cores), Some(7));
            assert_eq!(topology.partition(&cpu_set(0..16), 16, Capacity::Cores).unwrap().width, 8);
            assert!(topology.partition(&cpu_set(0..33), 16, Capacity::Cores).is_none());
            let groups = Groups::build_in(
                Some((topology, allowed)),
                ThreadPoolBuilder::new(NZUsize!(16)),
                Capacity::Cores,
            )
            .unwrap();
            assert_eq!(groups.pool().group_widths(), [8, 8]);
            assert_eq!(
                groups.groups.iter().map(Group::home).collect::<Vec<_>>(),
                [Some(0), Some(1)],
            );
        }

        #[test]
        #[cfg_attr(miri, ignore)]
        fn sysfs_reader_rejects_incomplete_or_unconfirmed_caches() {
            let sysfs = Sysfs::new();
            // CPU 0 has a higher-level cache leaf without its sharing list.
            sysfs.leaf(0, 8, "Data", 2, Some("0"));
            sysfs.leaf(0, 1, "Unified", 3, None);
            // CPU 1 claims CPU 2, which reports no cache.
            sysfs.leaf(1, 0, "Unified", 3, Some("1-2"));
            sysfs.write("cpu2/topology/core_cpus_list", "2");
            // Differently formatted reports describe the same cache. The leaf index
            // need not match, and a higher-level instruction cache has no effect.
            sysfs.cpu(3, "3-4", "3");
            sysfs.leaf(3, 8, "Instruction", 4, Some("3"));
            // An equal level chooses the same leaf regardless of enumeration order.
            sysfs.leaf(4, 9, "Unified", 3, Some("4"));
            sysfs.leaf(4, 7, "Unified", 2, Some("4"));
            sysfs.leaf(4, 2, "Unified", 3, Some("4,3"));
            for (cpu, list) in [(5, ""), (6, "6-"), (7, "8")] {
                sysfs.leaf(cpu, 0, "Unified", 3, Some(list));
                sysfs.leaf(cpu, 1, "Data", 2, Some(&cpu.to_string()));
            }
            let topology = sysfs.read();
            assert_eq!(topology.domains.len(), 1);
            assert_eq!(topology.domains[0].within(&cpu_set([3, 4])).1, 2, "cache members");
            for cpu in [0, 1, 2, 5, 6, 7] {
                assert!(topology.domain_of(cpu).is_none(), "CPU {cpu}");
            }
        }

        #[test]
        #[cfg_attr(miri, ignore)]
        fn sysfs_single_cache_host_and_single_allowed_cache() {
            let sysfs = Sysfs::new();
            for cpu in 0..8 {
                sysfs.cpu(cpu, "0-7", &cpu.to_string());
            }
            let allowed = cpu_set(0..8);
            let build = |topology| {
                Groups::build_in(
                    Some((Box::leak(Box::new(topology)), allowed)),
                    ThreadPoolBuilder::new(NZUsize!(8)),
                    Capacity::Cores,
                )
                .unwrap()
            };
            let single_cache = build(sysfs.read());
            assert_eq!(single_cache.pool().group_widths(), [8]);
            assert!(single_cache.groups[0].home().is_none(), "single-cache home");

            for cpu in 8..16 {
                sysfs.cpu(cpu, "8-15", &cpu.to_string());
            }
            let one_allowed_cache = build(sysfs.read());
            assert_eq!(one_allowed_cache.pool().group_widths(), [7, 1]);
            assert!(one_allowed_cache.groups[0].home().is_none(), "initial home");
        }

        /// Build a placement problem without creating threads or reading the host's CPU mask.
        fn allocation<'a>(
            topology: &'a Topology,
            allowed: &'a CpuSet,
            workers: usize,
        ) -> Allocation<'a> {
            let width = Groups::group_width(topology, allowed, Capacity::Cpus).unwrap_or(workers);
            Allocation {
                topology,
                allowed,
                groups: (0..workers)
                    .step_by(width)
                    .map(|start| (width.min(workers - start), None))
                    .collect(),
                share: None,
                reserved: CpuSet::empty(),
            }
        }

        fn assert_share(plan: &Allocation<'_>, expected: impl IntoIterator<Item = usize>) {
            assert_eq!(
                plan.share.unwrap().cpus().collect::<Vec<_>>(),
                expected.into_iter().collect::<Vec<_>>()
            );
        }

        /// Two threads per core, with both threads of each core discovered together.
        fn smt_topology(caches: usize, cores_per_cache: usize) -> Topology {
            let domains = (0..caches)
                .map(|cache| {
                    let offset = cache * cores_per_cache * 2;
                    let cores: Vec<_> = (offset..offset + cores_per_cache)
                        .map(|cpu| vec![cpu, cpu + cores_per_cache])
                        .collect();
                    let mut domain = Domain::new(cores.iter().flatten().copied().collect());
                    domain.cores = cores;
                    domain
                })
                .collect();
            Topology::from_domains(domains).unwrap()
        }

        #[test]
        fn cpu_lists_parse_ids_and_inclusive_ranges() {
            let parsed = CpuSet::parse("4,0-2,1,9\n").unwrap();
            assert_eq!(parsed.cpus().collect::<Vec<_>>(), [0, 1, 2, 4, 9]);
            for list in ["", "1,", "2-1", "1-2-3", "-1", "+1", "1,,2", "1-999999"] {
                assert!(CpuSet::parse(list).is_none(), "{list}");
            }
        }

        #[test]
        fn cache_and_core_reports_require_agreement() {
            let caches = ["0-3", "3,0-2", "0-3", "0-3", "4-5", "4-5", "0-6", "7-8", "8", "9"];
            let siblings = ["0-1", "1,0", "2-4", "2-4", "2-4", "4-5", "6", "7", "8", "9"];
            let topology = Topology::from_reports(
                &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
                &caches.map(CpuSet::parse),
                &siblings.map(CpuSet::parse),
            )
            .unwrap();
            assert_eq!(
                topology.domains.iter().map(|domain| domain.cpus.as_ref()).collect::<Vec<_>>(),
                [&[0, 1, 2, 3][..], &[4, 5][..], &[8][..], &[9][..]],
            );
            assert_eq!(topology.domains[0].cores_in(&cpu_set(0..4)), 3);
            assert_eq!(topology.domains[1].cores_in(&cpu_set(4..6)), 2);
            assert!(!topology.has_cores(&cpu_set([0, 1]), 2));
            assert!(topology.has_cores(&cpu_set([1, 2]), 2));
            assert!(topology.has_cores(&cpu_set([6, 7]), 2));
        }

        #[test]
        fn reservations_count_floating_cores() {
            let topology = smt_topology(2, 4);
            let allowed = cpu_set(0..16);
            for (workers, expect_remainder) in [(4, true), (5, false)] {
                let (homes, floating) = topology.reservations(
                    &allowed,
                    [(4, Some(0)), (workers, None)],
                    Capacity::Cores,
                );
                assert!(homes[0] == Some(cpu_set(0..8)));
                assert!(homes[1].is_none());
                assert!(floating == expect_remainder.then(|| cpu_set(8..16)));
            }
        }

        #[test]
        fn disputed_siblings_preserve_discovery_order_and_independent_cores() {
            let caches = ["0-3", "0-3", "0-3", "0-3", "4", "5"];
            let siblings = ["0-1", "1", "2-3", "3,2", "4", "5"];
            let topology = Topology::from_reports(
                &[5, 3, 0, 1, 2, 4],
                &caches.map(CpuSet::parse),
                &siblings.map(CpuSet::parse),
            )
            .unwrap();
            assert_eq!(topology.domains[1].cpus.as_ref(), [3, 0, 1, 2]);
            assert_eq!(topology.domains[1].cores, [vec![3, 2], vec![0], vec![1]]);
            assert!(topology.has_cores(&cpu_set([0, 1]), 2), "disputed siblings");
            assert!(!topology.has_cores(&cpu_set([2, 3]), 2), "agreed siblings");
        }

        #[test]
        fn independent_pools_also_partition_every_hardware_thread() {
            let topology = smt_topology(4, 8);
            let allowed = cpu_set(0..64);
            let layout = Groups::layout(&topology, &allowed, 64, Capacity::Cores);
            let partition = layout.partition.unwrap();
            assert!(matches!(layout.capacity, Capacity::Cpus), "logical exact partition");
            assert_eq!(partition.width, 16);
            for (index, &(home, cpus)) in partition.homes.iter().enumerate() {
                assert_eq!(usize::from(home), index);
                assert_eq!(
                    cpus.cpus().collect::<Vec<_>>(),
                    (index * 16..(index + 1) * 16).collect::<Vec<_>>(),
                );
            }
        }

        #[test]
        #[cfg_attr(miri, ignore = "allocator matrix is covered by nextest")]
        fn coordinated_shares_match_main_on_smt_and_non_smt() {
            let widths = [[16, 16], [38, 20], [40, 24], [20, 10], [8, 8], [24, 8]];
            // Exact logical CPU masks recorded from the allocator on main.
            let cases = [
                ((2, 1), [
                    (0, 0),
                    (0, 0),
                    (0, 0),
                    (0, 0),
                    (0x0000_0000_0000_00ff, 0x0000_0000_0000_ff00),
                    (0, 0),
                ]),
                ((2, 2), [
                    (0x0000_0000_0000_ffff, 0x0000_0000_ffff_0000),
                    (0, 0),
                    (0, 0),
                    (0x0000_0000_0aa0_ffff, 0x0000_0000_f55f_0000),
                    (0x0000_0000_0000_ffff, 0x0000_0000_ffff_0000),
                    (0x0000_0000_aaaa_ffff, 0x0000_0000_5555_0000),
                ]),
                ((4, 1), [
                    (0x0000_0000_0000_ffff, 0x0000_0000_ffff_0000),
                    (0, 0),
                    (0, 0),
                    (0x0000_0000_cf00_ffff, 0x0000_0000_30ff_0000),
                    (0x0000_0000_0000_00ff, 0x0000_0000_0000_ff00),
                    (0x0000_0000_00ff_ffff, 0x0000_0000_ff00_0000),
                ]),
                ((4, 2), [
                    (0x0000_0000_0000_ffff, 0x0000_0000_ffff_0000),
                    (0x0ff5_0000_ffff_ffff, 0xf00a_ffff_0000_0000),
                    (0x5555_0000_ffff_ffff, 0xaaaa_ffff_0000_0000),
                    (0x0000_ffff_0000_ffff, 0x0000_0000_ffff_0000),
                    (0x0000_0000_0000_ffff, 0x0000_0000_ffff_0000),
                    (0x0000_ffff_0000_ffff, 0x0000_0000_ffff_0000),
                ]),
            ];
            for ((caches, threads), expected) in cases {
                let cache_width = 8 * threads;
                let topology = Topology::from_domains(
                    (0..caches)
                        .map(|cache| {
                            let start = cache * cache_width;
                            let mut domain = Domain::new((start..start + cache_width).collect());
                            domain.group_cores(|cpu| cpu / threads);
                            domain
                        })
                        .collect(),
                ).unwrap();
                let allowed = cpu_set(0..caches * cache_width);
                for (widths, (a, b)) in widths.into_iter().zip(expected) {
                    let mut plans = widths.map(|workers| {
                        let layout = Groups::layout(&topology, &allowed, workers, Capacity::Cpus);
                        let mut plan = allocation(&topology, &allowed, workers);
                        if let Some(partition) = layout.partition {
                            plan.groups = partition.homes.iter()
                                .map(|&(home, _)| (partition.width, Some(home)))
                                .collect();
                        } else {
                            assert_eq!(
                                layout.width.unwrap_or(workers).min(workers),
                                plan.groups[0].0,
                            );
                        }
                        plan
                    });
                    Allocation::split(&mut plans);
                    let actual = plans.map(|plan| plan.share.map_or(0, |mask| {
                        mask.cpus().fold(0u64, |bits, cpu| bits | (1 << cpu))
                    }));
                    assert_eq!(
                        actual, [a, b],
                        "{caches} caches, {threads} threads per core, {widths:?}",
                    );
                }
            }
        }

        #[test]
        fn split_spreads_workers_across_cores() {
            let topology = smt_topology(1, 4);
            let full = cpu_set(0..8);
            let restricted = cpu_set([0, 1, 2, 3, 7]);

            // With the restricted mask, only the last core has two eligible threads.
            // Each pool needs one of them, whichever pool chooses first.
            for (allowed, widths) in [
                (full, [5, 3]),
                (full, [3, 5]),
                (full, [4, 4]),
                (restricted, [3, 2]),
                (restricted, [2, 3]),
            ] {
                let mut plans = widths.map(|n| allocation(&topology, &allowed, n));
                Allocation::split(&mut plans);
                let a = plans[0].share.unwrap();
                let b = plans[1].share.unwrap();
                assert_eq!(a.intersection(&b).1, 0);
                for plan in plans {
                    let cpus = plan.share.unwrap();
                    assert_eq!(cpus.cpus().count(), plan.workers());
                    assert!(
                        cpus.cpus().all(|cpu| allowed.contains(cpu)),
                        "the share must stay within the creator's mask"
                    );
                    let cores = cpu_set(cpus.cpus().map(|cpu| cpu % 4));
                    assert_eq!(
                        cores.cpus().count(),
                        plan.workers().min(4),
                        "widths {widths:?}, CPUs {:?}",
                        cpus.cpus().collect::<Vec<_>>()
                    );
                }
            }
        }

        #[test]
        fn split_spreads_workers_with_different_creator_masks() {
            let topology = smt_topology(1, 4);
            let a = cpu_set([0, 1, 2, 6]);
            let b = cpu_set([0, 2, 3, 7]);
            let mut plans = [allocation(&topology, &a, 2), allocation(&topology, &b, 2)];

            // B cannot use CPU 6. If A takes 0 and 2, B gets both threads of core 3.
            //
            //   core       0 1 2 3
            //   CPUs 0-3   A A B B
            //   CPUs 4-7   . . A B
            Allocation::split(&mut plans);
            assert_share(&plans[1], [2, 3, 7]);
            assert_share(&plans[0], [0, 1, 6]);
        }

        #[test]
        fn split_prefers_a_spare_both_creators_can_use() {
            let topology = smt_topology(1, 4);
            let a = cpu_set([0, 1, 2, 3, 7]);
            let b = cpu_set([0, 1, 2, 3, 4, 7]);
            let mut plans = [allocation(&topology, &a, 3), allocation(&topology, &b, 3)];

            // A can take CPU 3 and leave its sibling 7 for B. Taking 2 instead
            // leaves B with both threads of core 3.
            //
            //   core       0 1 2 3
            //   CPUs 0-3   A A B A
            //   CPUs 4-7   B . . B
            Allocation::split(&mut plans);
            assert_share(&plans[1], [2, 4, 7]);
            assert_share(&plans[0], [0, 1, 3]);
        }

        #[test]
        fn split_uses_the_allowed_thread_of_each_core() {
            let topology = smt_topology(1, 4);
            let allowed = cpu_set([0, 4, 5, 6, 7]);
            let mut plans = [3, 2].map(|n| allocation(&topology, &allowed, n));

            // Only core 0 has both threads available. Each pool needs one of them.
            Allocation::split(&mut plans);
            assert_share(&plans[0], [0, 5, 6]);
            assert_share(&plans[1], [4, 7]);
        }

        #[test]
        fn split_keeps_spare_threads_with_their_cores() {
            let topology = smt_topology(1, 4);
            let allowed = cpu_set(0..8);
            let mut plans = [2, 2].map(|n| allocation(&topology, &allowed, n));
            Allocation::split(&mut plans);
            assert_share(&plans[0], [0, 1, 4, 5]);
            assert_share(&plans[1], [2, 3, 6, 7]);
        }

        #[test]
        fn split_spreads_homes_and_remainders_across_cores() {
            let topology = smt_topology(2, 8);
            let allowed = cpu_set(0..32);
            let mut plans = [23, 2].map(|n| allocation(&topology, &allowed, n));
            plans[1].groups[0].1 = Some(1);

            // A fills cache 0 and needs seven CPUs in cache 1, where B has a
            // two-core home. Only one of B's cores has to be shared.
            Allocation::split(&mut plans);
            assert_share(&plans[0], (0..16).chain(18..25).chain(26..32));
            assert_share(&plans[1], [16, 17, 25]);
        }

        #[test]
        fn split_keeps_38_and_20_workers_on_five_and_three_caches() {
            // Interleave CPU numbers so a contiguous range would span all eight caches.
            let lists: Vec<_> = (0..64).map(|cpu| (cpu, (cpu % 8).to_string())).collect();
            let topology = Topology::from_lists(&lists).unwrap();
            let allowed = cpu_set(0..64);
            let mut plans = [38, 20].map(|n| allocation(&topology, &allowed, n));

            // Each pool also gets the spare CPUs in its caches.
            Allocation::split(&mut plans);
            assert_share(&plans[0], (0..64).filter(|cpu| cpu % 8 < 5));
            assert_share(&plans[1], (0..64).filter(|cpu| cpu % 8 >= 5));
        }

        #[test]
        fn split_fits_whole_groups_before_taking_spares() {
            let lists: Vec<_> = (0..16).map(|cpu| (cpu, (cpu / 8).to_string())).collect();
            let topology = Topology::from_lists(&lists).unwrap();
            let allowed = cpu_set(0..16);
            for home in [None, Some(0)] {
                // A can put seven workers in each cache whether or not it already has a home.
                //
                //   cache 0    cache 1
                //   AAAAAAAB   AAAAAAAC
                let mut plans = [14, 1, 1].map(|n| allocation(&topology, &allowed, n));
                plans[0].groups[0].1 = home;
                Allocation::split(&mut plans[..2]);
                Allocation::split(&mut plans);
                assert_share(&plans[0], (0..7).chain(8..15));
                assert_share(&plans[1], [7]);
                assert_share(&plans[2], [15]);
            }
        }

        #[test]
        fn split_fits_whole_groups_across_pools_before_remainders() {
            let lists: Vec<_> = (0..24).map(|cpu| (cpu, (cpu / 8).to_string())).collect();
            let topology = Topology::from_lists(&lists).unwrap();
            let allowed = cpu_set(0..24);

            // The three extra workers can use one spare in each cache.
            //
            //   A = 7 + 3       B = 7 + 7
            //   AAAAAAAA        ABBBBBBB        ABBBBBBB
            for widths in [[10, 14], [14, 10]] {
                let mut plans = widths.map(|n| allocation(&topology, &allowed, n));
                Allocation::split(&mut plans);
                for plan in plans {
                    let share = plan.share.unwrap();
                    let mut counts: Vec<_> = topology
                        .domains
                        .iter()
                        .map(|domain| domain.cpus_in(&share).count())
                        .collect();
                    counts.sort_unstable();
                    let expected = if plan.workers() == 10 {
                        [1, 1, 8]
                    } else {
                        [0, 7, 7]
                    };
                    assert_eq!(counts, expected);
                }
            }
        }

        #[test]
        fn split_places_single_worker_pools_last_on_ties() {
            let lists: Vec<_> = (0..8).map(|cpu| (cpu, (cpu / 4).to_string())).collect();
            let topology = Topology::from_lists(&lists).unwrap();
            let allowed = cpu_set(0..8);

            // A and B can share one cache when the four workers in C arrive.
            //
            //   cache 0   cache 1
            //   AAAA      BBBB
            //   CCCC      ABAA
            let mut plans = [1, 1, 4].map(|n| allocation(&topology, &allowed, n));
            Allocation::split(&mut plans[..2]);
            assert_share(&plans[0], 0..4);
            assert_share(&plans[1], 4..8);
            Allocation::split(&mut plans);
            assert_share(&plans[2], 0..4);

            // A single worker with fewer choices still picks first.
            let narrow = cpu_set([0, 1, 4]);
            let mut plans = [
                allocation(&topology, &allowed, 4),
                allocation(&topology, &narrow, 1),
            ];
            Allocation::split(&mut plans);
            assert_share(&plans[0], 4..8);
            assert_share(&plans[1], 0..2);
        }

        #[test]
        fn split_breaks_capacity_ties_with_previous_placement() {
            let lists: Vec<_> = (0..24).map(|cpu| (cpu, (cpu / 8).to_string())).collect();
            let topology = Topology::from_lists(&lists).unwrap();
            let allowed = cpu_set(0..24);

            // Cache 0 has only six free CPUs. Caches 1 and 2 can each hold the whole group.
            for (previous, expected) in [(0..8, 8..16), (16..24, 16..24)] {
                let mut plans = [2, 7].map(|n| allocation(&topology, &allowed, n));
                plans[0].groups[0].1 = Some(0);
                plans[1].share = Some(cpu_set(previous));
                Allocation::split(&mut plans);
                assert_share(&plans[1], expected);
            }
        }

        /// Compare every three-worker mask combination with all six assignments.
        #[test]
        #[cfg_attr(miri, ignore = "exhaustive combinatorial check")]
        fn cpu_matching_finds_every_feasible_split() {
            let permutations = [
                [0, 1, 2],
                [0, 2, 1],
                [1, 0, 2],
                [1, 2, 0],
                [2, 0, 1],
                [2, 1, 0],
            ];
            for bits in 0..1 << 9 {
                // Three bits per worker select its eligible CPUs.
                let choices: [CpuSet; 3] = std::array::from_fn(|worker| {
                    cpu_set((0..3).filter(|cpu| bits & (1 << (3 * worker + cpu)) != 0))
                });
                let valid = |cpus: &[usize; 3]| {
                    choices
                        .iter()
                        .zip(cpus)
                        .all(|(mask, &cpu)| mask.contains(cpu))
                };

                // An assignment must cover every worker without sharing a CPU.
                let found = match_cpus(&choices);
                assert_eq!(
                    found.is_some(),
                    permutations.iter().any(valid),
                    "{bits:09b}"
                );
                if let Some(cpus) = found {
                    assert!(
                        permutations
                            .iter()
                            .any(|p| p == cpus.as_slice() && valid(p))
                    );
                }
            }
        }

        /// A home reserves every allowed CPU of its domain, including those beyond its group's
        /// width, and floating workers get the rest.
        #[test]
        fn reservations_keep_spare_domain_cpus() {
            let lists: Vec<_> = (0..16).map(|cpu| (cpu, (cpu / 8).to_string())).collect();
            let topology = Topology::from_lists(&lists).unwrap();
            let (homes, floating) =
                topology.reservations(&cpu_set(0..16), [(7, Some(0)), (1, None)], Capacity::Cores);
            assert_eq!(
                homes[0].unwrap().cpus().collect::<Vec<_>>(),
                (0..8).collect::<Vec<_>>()
            );
            assert!(homes[1].is_none());
            assert_eq!(
                floating.unwrap().cpus().collect::<Vec<_>>(),
                (8..16).collect::<Vec<_>>()
            );
        }

        /// When the homes reserve every allowed CPU, floating groups get no mask and fall back to
        /// their original masks.
        #[test]
        fn reservations_omit_floating_mask_at_capacity() {
            let lists: Vec<_> = (0..64).map(|cpu| (cpu, (cpu / 8).to_string())).collect();
            let topology = Topology::from_lists(&lists).unwrap();
            let groups = (0..8)
                .map(|home| (7, Some(home)))
                .chain([(7, None), (1, None)]);
            let (homes, floating) = topology.reservations(&cpu_set(0..64), groups, Capacity::Cores);
            assert!(floating.is_none());
            for (home, mask) in homes[..8].iter().enumerate() {
                let mask = mask.unwrap();
                assert_eq!(mask.cpus().count(), 8);
                assert!(mask.cpus().all(|cpu| cpu / 8 == home));
            }
            assert!(homes[8..].iter().all(Option::is_none));
        }

        /// A home keeps the allowed CPUs of its domain even when they are fewer than its group's
        /// workers, and floating workers get no mask when fewer CPUs remain than there are
        /// floating workers.
        #[test]
        fn reservations_keep_restricted_home_masks() {
            let lists: Vec<_> = (0..12).map(|cpu| (cpu, (cpu >= 4).to_string())).collect();
            let topology = Topology::from_lists(&lists).unwrap();

            // A home narrower than its group keeps its domain's allowed CPUs, and floating workers
            // get the rest.
            let allowed = cpu_set([0, 2, 3, 5, 7, 9, 11]);
            let (homes, floating) = topology.reservations(
                &allowed,
                [(5, Some(0)), (2, None)],
                Capacity::Cores,
            );
            assert_eq!(homes[0].unwrap().cpus().collect::<Vec<_>>(), vec![0, 2, 3]);
            assert_eq!(
                floating.unwrap().cpus().collect::<Vec<_>>(),
                vec![5, 7, 9, 11]
            );

            // Floating workers get no mask when the home reserves every allowed CPU.
            let (homes, floating) =
                topology.reservations(&cpu_set(0..4), [(3, Some(0)), (3, None)], Capacity::Cores);
            assert_eq!(homes[0].unwrap().cpus().count(), 4);
            assert!(floating.is_none());
        }

        /// Floating workers get a mask when exactly one CPU remains per floating worker, and none
        /// when one fewer remains.
        #[test]
        fn reservations_float_at_exact_capacity() {
            let lists: Vec<_> = (0..8).map(|cpu| (cpu, (cpu / 4).to_string())).collect();
            let topology = Topology::from_lists(&lists).unwrap();
            let allowed = cpu_set(0..8);
            let (_, floating) = topology.reservations(
                &allowed,
                [(3, Some(0)), (4, None)],
                Capacity::Cores,
            );
            assert_eq!(
                floating.unwrap().cpus().collect::<Vec<_>>(),
                (4..8).collect::<Vec<_>>()
            );
            let (_, floating) = topology.reservations(
                &allowed,
                [(3, Some(0)), (5, None)],
                Capacity::Cores,
            );
            assert!(floating.is_none());
        }

        /// The group width follows the domain with the most allowed cores, minus one worker from
        /// six allowed cores up, and is unavailable when no domain allows two cores.
        #[test]
        fn group_width_leaves_slack_in_wide_domains() {
            // Domains of 8, 6, 5, and 1 CPUs.
            let lists: Vec<_> = (0..20)
                .map(|cpu| {
                    let domain = match cpu {
                        0..8 => 0,
                        8..14 => 1,
                        14..19 => 2,
                        _ => 3,
                    };
                    (cpu, domain.to_string())
                })
                .collect();
            let topology = Topology::from_lists(&lists).unwrap();
            let widths = [
                cpu_set(0..20),
                cpu_set(8..20),
                cpu_set(14..20),
                cpu_set([0, 8, 14, 19]),
            ]
            .map(|allowed| Groups::group_width(&topology, &allowed, Capacity::Cores));
            assert_eq!(widths, [Some(7), Some(5), Some(5), None]);
        }

        /// Scattered CPU ids listed out of order. Domain 0 holds 9, 2, and 14, domain 1 holds 5,
        /// 11, and 0, domain 2 holds 7, 12, and 3, and domain 3 holds 1 and 4.
        fn scattered_topology() -> Topology {
            let lists: Vec<_> = [
                (9, 0),
                (2, 0),
                (5, 1),
                (14, 0),
                (11, 1),
                (7, 2),
                (0, 1),
                (12, 2),
                (1, 3),
                (3, 2),
                (4, 3),
            ]
            .into_iter()
            .map(|(cpu, domain): (usize, u8)| (cpu, domain.to_string()))
            .collect();
            Topology::from_lists(&lists).unwrap()
        }

        /// A partition gives each domain with allowed CPUs one group, as wide as its allowed CPUs,
        /// whose mask holds exactly those CPUs.
        #[test]
        fn partition_assigns_allowed_cpus_by_domain() {
            let topology = scattered_topology();

            // Two allowed CPUs in each of domains 0 to 2 and none in domain 3.
            let mut allowed = [14, 0, 9, 3, 5, 12];
            let partition = topology
                .partition(&cpu_set(allowed), allowed.len(), Capacity::Cores)
                .unwrap();
            assert_eq!(partition.width, 2);
            let homes: Vec<u16> = partition.homes.iter().map(|&(home, _)| home).collect();
            assert_eq!(homes, vec![0, 1, 2]);

            // Each home's mask stays within its domain, and the homes together hold exactly the
            // allowed CPUs.
            for (home, mask) in partition.homes.iter() {
                assert!(
                    mask.cpus()
                        .all(|cpu| topology.domain_of(cpu) == Some(*home))
                );
            }
            let mut covered: Vec<usize> = partition
                .homes
                .iter()
                .flat_map(|(_, mask)| mask.cpus())
                .collect();
            covered.sort_unstable();
            allowed.sort_unstable();
            assert_eq!(covered, allowed);
        }

        /// Partitioning rejects unequal allowed CPU counts across domains, unknown CPUs, mismatched
        /// worker counts, a single allowed domain, and domains with only one allowed CPU.
        #[test]
        fn partition_rejects_inexact_geometry() {
            let topology = scattered_topology();
            let even: &[usize] = &[9, 14, 5, 0, 12, 3];

            // Each case violates at least one requirement of an exact partition.
            let cases: [(&[usize], usize, &str); 7] = [
                (&[9, 14, 5, 11, 0, 12], 6, "uneven allowed domains"),
                (
                    &[9, 14, 5, 0, 12, 3, 20],
                    6,
                    "an allowed CPU outside every domain",
                ),
                (
                    &[9, 14, 5, 0, 12, 3, 20],
                    7,
                    "an allowed CPU outside every domain",
                ),
                (even, 4, "fewer workers than allowed CPUs"),
                (even, 8, "more workers than allowed CPUs"),
                (&[9, 14], 2, "a single allowed domain"),
                (&[9, 5, 12], 3, "one allowed CPU per domain"),
            ];
            for (allowed, parallelism, case) in cases {
                let allowed = cpu_set(allowed.iter().copied());
                assert!(
                    topology.partition(&allowed, parallelism, Capacity::Cores).is_none(),
                    "the partition must reject {case}"
                );
            }
        }

        /// Builds a pool with a fixture topology and the calling thread's real affinity.
        fn build_on_host(
            topology: Option<&'static Topology>,
            builder: ThreadPoolBuilder,
            capacity: Capacity,
        ) -> Result<Groups, ThreadPoolBuildError> {
            Groups::build_in(
                topology.and_then(|topology| Some((topology, thread_affinity()?))),
                builder,
                capacity,
            )
        }

        /// A leaked two-domain topology that splits up to eight of the calling thread's allowed
        /// CPUs into two halves of equal size.
        fn split_topology() -> Option<(&'static Topology, Vec<usize>, Vec<usize>)> {
            let mut cpus = allowed_cpus();
            if cpus.len() < 4 {
                return None;
            }
            cpus.truncate(cpus.len().min(8) / 2 * 2);
            let (a, b) = cpus.split_at(cpus.len() / 2);
            Some((cache_layout(a, b), a.to_vec(), b.to_vec()))
        }

        /// The two slices list CPUs in cache discovery order.
        fn cache_layout(a: &[usize], b: &[usize]) -> &'static Topology {
            let lists: Vec<_> = a
                .iter()
                .map(|&cpu| (cpu, "a".to_string()))
                .chain(b.iter().map(|&cpu| (cpu, "b".to_string())))
                .collect();
            Box::leak(Box::new(Topology::from_lists(&lists).unwrap()))
        }

        /// Threads are split into groups no wider than a domain, in order, with the remainder
        /// in the last group.
        #[test]
        #[cfg_attr(miri, ignore)]
        fn build_splits_threads_by_domain_width() {
            let Some((topology, a, _)) = split_topology() else {
                return;
            };

            let width = if a.len() >= SLACK_FROM {
                a.len() - 1
            } else {
                a.len()
            };
            let groups = build_on_host(
                Some(topology),
                ThreadPoolBuilder::new(NZUsize!(2 * width + 1)), Capacity::Cores,
            )
            .unwrap();
            let widths: Vec<usize> = groups.groups().iter().map(Group::width).collect();
            assert_eq!(widths, vec![width, width, 1]);
            assert_eq!(groups.pool().current_num_threads(), 2 * width + 1);
            assert!(groups.affinity.is_some());
        }

        /// Restricts the calling thread to `cpus`.
        fn restrict_to(cpus: &[usize]) {
            let mut mask = CpuSet::empty();
            for &cpu in cpus {
                mask.set(cpu);
            }
            assert!(set_thread_affinity(&mask), "the mask must be writable");
        }

        /// Run with four to eight real CPUs and restore the creator's mask on unwind.
        fn with_pools(run: impl FnOnce(RayonPools, &[usize])) {
            let cpus = allowed_cpus();
            if cpus.len() < 4 {
                return;
            }
            let cpus = &cpus[..cpus.len().min(8) / 2 * 2];
            let _restore = Restore(thread_affinity().unwrap());
            restrict_to(cpus);
            run(RayonPools::default(), cpus);
        }

        /// Use the supplied topology for every pool, even on a host with one cache.
        fn build_pool(
            pools: &RayonPools,
            topology: &'static Topology,
            workers: usize,
        ) -> Arc<Groups> {
            let affinity = Some((topology, thread_affinity().unwrap()));
            pools
                .build_in(affinity, ThreadPoolBuilder::new(NZUsize!(workers)))
                .unwrap()
                .groups
        }

        fn assert_masks(pool: &Groups, expected: &[usize]) {
            for mask in pool.pool().broadcast(|_| allowed_cpus()) {
                assert_eq!(mask, expected);
            }
        }

        /// Models two LLCs of one core with two threads each.
        fn two_smt_cores(cpus: &[usize]) -> &'static Topology {
            let domains = cpus.as_chunks::<2>().0.iter().map(|cpus| {
                let mut domain = Domain::new(cpus.to_vec());
                domain.cores.push(cpus.to_vec());
                domain
            });
            Box::leak(Box::new(Topology::from_domains(domains.collect()).unwrap()))
        }

        #[test]
        #[cfg_attr(miri, ignore)]
        fn coordinated_workers_accept_a_one_core_share() {
            with_pools(|pools, cpus| {
                let cpus = &cpus[..4];
                restrict_to(cpus);
                let topology = two_smt_cores(cpus);
                let first = build_pool(&pools, topology, 2);
                drop(first.local_in(0).expect("a cache with two logical CPUs fits"));
                restrict_to(&cpus[2..]);
                let second = build_pool(&pools, topology, 2);
                assert!(
                    first.homing.lock().share == Some(cpu_set(cpus[..2].iter().copied())),
                    "assigned share",
                );
                assert_masks(&first, &cpus[..2]);
                assert_masks(&second, &cpus[2..]);
            });
        }

        #[test]
        #[cfg_attr(miri, ignore)]
        fn coordinated_recovery_keeps_a_home_that_fits_its_cpu_share() {
            with_pools(|pools, cpus| {
                let cpus = &cpus[..4];
                restrict_to(cpus);
                let topology = two_smt_cores(cpus);
                let blocker = build_pool(&pools, topology, 3);
                let first = build_pool(&pools, topology, 2);
                drop(first.local_in(0).expect("overloaded pool can take a temporary home"));
                assert_eq!(first.homing.lock().temporary.as_deref(), Some(&[0][..]));

                restrict_to(&cpus[2..]);
                let second = build_pool(&pools, topology, 2);
                drop(blocker);
                assert!(first.homing.lock().temporary.is_none(), "split recovered");
                assert_eq!(first.groups[0].home(), Some(0), "home fits its share");
                assert_masks(&first, &cpus[..2]);
                assert_masks(&second, &cpus[2..]);
            });
        }

        #[test]
        #[cfg_attr(miri, ignore)]
        fn independent_exact_cpu_homes_accept_both_threads_of_one_core() {
            with_pools(|_, cpus| {
                let cpus = &cpus[..4];
                restrict_to(cpus);
                let topology = two_smt_cores(cpus);
                let groups = build_on_host(
                    Some(topology),
                    ThreadPoolBuilder::new(NZUsize!(4)),
                    Capacity::Cores,
                )
                .unwrap();
                assert_eq!(groups.pool().group_widths(), [2, 2]);
                let masks = groups.pool().broadcast(|_| allowed_cpus());
                assert_eq!(masks, [&cpus[..2], &cpus[..2], &cpus[2..], &cpus[2..]]);
            });
        }

        /// A borrowed worker must not displace either of two pools that fill the host.
        #[test]
        #[cfg_attr(miri, ignore)]
        fn pools_exclude_the_borrowed_thread() {
            with_pools(|pools, cpus| {
                if topology().is_none() {
                    return;
                }

                // Use real cache discovery and the public builder for all three pools.
                let build = || {
                    pools
                        .build(ThreadPoolBuilder::new(NZUsize!(cpus.len() / 2)))
                        .unwrap()
                };
                let _borrowed = pools
                    .build(ThreadPoolBuilder::new(NZUsize!(1)).use_current_thread())
                    .unwrap();
                let first = build();
                let second = build();

                // The two owned pools still have distinct halves of the creator's CPUs.
                let a = worker_cpu_masks(&first).unwrap();
                let b = worker_cpu_masks(&second).unwrap();
                for mask in a.iter().chain(&b) {
                    assert_eq!(mask.len(), cpus.len() / 2);
                }
                assert!(
                    a.iter()
                        .flatten()
                        .all(|cpu| !b.iter().flatten().any(|other| cpu == other))
                );
            });
        }

        /// The first pool can acquire a home before the second pool exists.
        #[test]
        #[cfg_attr(miri, ignore)]
        fn pools_preserve_an_existing_home() {
            with_pools(|pools, cpus| {
                let (a, b) = cpus.split_at(cpus.len() / 2);
                let topology = cache_layout(a, b);

                // First leave the pool free, then give it the second domain.
                let first = build_pool(&pools, topology, a.len());
                assert_masks(&first, cpus);
                let domain = topology.domain_of(b[0]).unwrap();
                drop(first.local_in(domain).unwrap());

                // Both submitters prefer the same domain. Only the first pool can use it.
                let second = build_pool(&pools, topology, a.len());
                assert!(second.local_in(domain).is_none());
                assert_masks(&first, b);
                assert_masks(&second, a);
                assert_eq!(allowed_cpus(), cpus);
            });
        }

        /// A home fixes the cache, but a new pool may need specific CPUs in it.
        #[test]
        #[cfg_attr(miri, ignore)]
        fn pools_share_a_home_with_a_restricted_builder() {
            with_pools(|pools, cpus| {
                let (a, b) = cpus.split_at(4.min(cpus.len() - 1));
                let topology = cache_layout(a, b);

                // The first pool can use any two CPUs in the first cache.
                let first = build_pool(&pools, topology, 2);
                drop(first.local_in(topology.domain_of(a[0]).unwrap()).unwrap());
                assert_masks(&first, a);

                // The restricted pool needs CPUs taken by the first reservation.
                let (required, spare) = a.split_at(a.len() - 2);
                restrict_to(required);
                let second = build_pool(&pools, topology, required.len());
                assert_masks(&first, spare);
                assert_masks(&second, required);

                // A restricted newcomer cannot take a CPU from the existing split.
                let third = build_pool(&pools, topology, 1);
                assert_masks(&first, spare);
                assert_masks(&second, required);
                assert_masks(&third, required);
                drop(third);
                assert_masks(&first, spare);
                assert_masks(&second, required);

                // The surviving pool regains its whole cache.
                drop(second);
                assert_masks(&first, a);
            });
        }

        /// A single cache needs no homes, but its CPUs can still be split between pools.
        #[test]
        #[cfg_attr(miri, ignore)]
        fn pools_share_a_single_cache() {
            with_pools(|pools, cpus| {
                let topology = cache_layout(cpus, &[]);
                let (a, b) = cpus.split_at(cpus.len() / 2);

                // A lone pool stays unhomed and can use the entire cache.
                let first = build_pool(&pools, topology, a.len());
                assert!(first.local().is_none());
                assert_masks(&first, cpus);

                // Joining and leaving change only the worker masks.
                let second = build_pool(&pools, topology, b.len());
                assert_masks(&first, a);
                assert_masks(&second, b);
                drop(second);
                assert_masks(&first, cpus);
                assert!(first.local().is_none());
            });
        }

        /// An unhomed pool regains the CPUs its start handler chose when a split ends.
        #[test]
        #[cfg_attr(miri, ignore)]
        fn pools_restore_start_handler_masks() {
            with_pools(|pools, cpus| {
                if topology().is_none() {
                    return;
                }

                // The workers can use CPUs outside their creator's mask.
                let (a, b) = cpus[..4].split_at(2);
                restrict_to(a);
                let all = cpus.to_vec();
                let builder =
                    ThreadPoolBuilder::new(NZUsize!(2)).start_handler(move |_| restrict_to(&all));
                let first = pools.build(builder).unwrap();
                assert_masks(&first.groups, cpus);

                // Only the split confines the workers to the creator's CPUs.
                restrict_to(b);
                let second = pools.build(ThreadPoolBuilder::new(NZUsize!(2))).unwrap();
                assert_masks(&first.groups, a);
                drop(second);
                assert_masks(&first.groups, cpus);
            });
        }

        /// Startup restrictions can leave a worker unable to use its preferred CPUs.
        #[test]
        #[cfg_attr(miri, ignore)]
        fn restricted_workers_stay_in_their_pool() {
            with_pools(|pools, cpus| {
                let cpus = &cpus[..4];
                restrict_to(cpus);
                let topology = cache_layout(&cpus[..2], &cpus[2..]);

                // The first pool has a full group and one floating worker.
                //
                //                 cache 0   cache 1
                //   pool            A A       A B
                //   A worker 0      x .       x x
                //   A worker 2      . x       . x
                let full = [cpus[0], cpus[2], cpus[3]];
                let floating = [cpus[1], cpus[3]];
                let builder = ThreadPoolBuilder::new(NZUsize!(3)).start_handler(move |worker| {
                    match worker.index {
                        0 => restrict_to(&full),
                        2 => restrict_to(&floating),
                        _ => {}
                    }
                });
                let first =
                    Arc::new(build_on_host(Some(topology), builder, Capacity::Cpus).unwrap());
                pools.register(&first);

                // Give B the only CPU in the second cache that worker 2 can use.
                restrict_to(&cpus[3..]);
                let second = build_pool(&pools, topology, 1);
                assert_masks(&second, &cpus[3..]);

                // Worker 0 has only one CPU at home. Worker 2 cannot use the spare CPU.
                drop(first.local_in(0).unwrap());
                let masks = first.pool().broadcast(|_| allowed_cpus());
                assert_eq!(masks[0], full[..2]);
                assert_eq!(masks[1], cpus[..2]);
                assert_eq!(masks[2], floating[..1]);

                // Returning to independent placement still respects both startup restrictions.
                drop(second);
                let masks = first.pool().broadcast(|_| allowed_cpus());
                assert_eq!(masks[0], full);
                assert_eq!(masks[2], floating[1..]);
            });
        }

        /// A pool with only one CPU per cache still needs a share.
        #[test]
        #[cfg_attr(miri, ignore)]
        fn pools_respect_scattered_cpus() {
            with_pools(|pools, cpus| {
                let (a, b) = cpus.split_at(cpus.len() / 2);
                let topology = cache_layout(a, b);

                // Leave one CPU in each cache for the second builder.
                let first = build_pool(&pools, topology, cpus.len() - 2);
                restrict_to(&[a[0], b[0]]);
                let second = build_pool(&pools, topology, 2);
                assert_masks(&first, &[&a[1..], &b[1..]].concat());
                assert_masks(&second, &[a[0], b[0]]);
                assert!(second.local_in(topology.domain_of(a[0]).unwrap()).is_none());
                assert!(second.local_in(topology.domain_of(b[0]).unwrap()).is_none());
                drop(second);
                assert_masks(&first, cpus);
            });
        }

        /// A job keeps its pool registered even when it needs no placement lease.
        #[test]
        #[cfg_attr(miri, ignore)]
        fn pools_retain_an_offloaded_job_without_a_home() {
            with_pools(|pools, cpus| {
                let (a, b) = cpus.split_at(cpus.len() / 2);
                let topology = cache_layout(a, b);

                // The second pool cannot home its workers in either cache.
                let first = build_pool(&pools, topology, cpus.len() - 2);
                restrict_to(&[a[0], b[0]]);
                let second = build_pool(&pools, topology, 2);
                let pool = second.pool().clone();
                let strategy = Rayon::with_groups(second);
                let (started, wait) = mpsc::channel();
                let (release, hold) = mpsc::channel();

                // Drop every strategy handle and the future while the job is running.
                let job = strategy.spawn(100_000, move |strategy| {
                    drop(strategy);
                    started.send(()).unwrap();
                    let _ = hold.recv_timeout(Duration::from_secs(10));
                });
                wait.recv_timeout(Duration::from_secs(10)).unwrap();
                drop(job);
                drop(strategy);
                drop(pools);
                assert_masks(&first, &[&a[1..], &b[1..]].concat());

                // Wait for the worker to finish the job before checking the survivor.
                release.send(()).unwrap();
                pool.broadcast(|_| ());
                assert_masks(&first, cpus);
            });
        }

        /// A start handler can service its own pool's broadcasts during a foreign install.
        #[test]
        #[cfg_attr(miri, ignore)]
        fn pools_replay_the_split_after_the_start_handler() {
            with_pools(|pools, cpus| {
                let (a, b) = cpus.split_at(cpus.len() / 2);
                let topology = cache_layout(a, b);

                // Keep one worker inside a foreign install while it drains its own queue.
                let foreign = ThreadPoolBuilder::new(NZUsize!(1)).build().unwrap();
                let (entered, wait) = mpsc::channel();
                let (release, hold) = mpsc::channel();
                let hold = Mutex::new(hold);
                let (ready, done) = mpsc::channel();
                let builder =
                    ThreadPoolBuilder::new(NZUsize!(a.len())).start_handler(move |worker| {
                        if worker.index == 0 {
                            let released = foreign.install(|| {
                                entered.send(()).unwrap();
                                hold.lock().recv_timeout(Duration::from_secs(10))
                            });
                            ready.send(released).unwrap();
                        }
                    });
                let first =
                    Arc::new(build_on_host(Some(topology), builder, Capacity::Cpus).unwrap());
                pools.register(&first);
                wait.recv_timeout(Duration::from_secs(10)).unwrap();

                // All workers see the split before the handler returns.
                let second = build_pool(&pools, topology, b.len());
                first.pool().broadcast(|_| ());
                release.send(()).unwrap();
                done.recv_timeout(Duration::from_secs(10))
                    .unwrap()
                    .expect("the start handler must stay blocked until the split is delivered");
                assert_masks(&first, a);
                assert_masks(&second, b);
            });
        }

        /// CPUs without a cache ID remain usable by workers with no home.
        #[test]
        #[cfg_attr(miri, ignore)]
        fn pools_use_cpus_missing_from_the_cache_snapshot() {
            with_pools(|pools, cpus| {
                // Only the first three CPUs appear in the snapshot.
                restrict_to(&cpus[..4]);
                let topology = cache_layout(&cpus[..3], &[]);
                let first = build_pool(&pools, topology, 2);
                let second = build_pool(&pools, topology, 2);
                assert_masks(&first, &cpus[..2]);
                assert_masks(&second, &cpus[2..4]);
            });
        }

        #[test]
        #[cfg_attr(miri, ignore)]
        fn pools_retry_after_overflow() {
            with_pools(|pools, cpus| {
                let (a, b) = cpus.split_at(cpus.len() / 2);
                let topology = cache_layout(a, b);

                // Build on two threads with the same inherited mask.
                let build = || build_pool(&pools, topology, a.len());
                let (first, second) = std::thread::scope(|scope| {
                    let other = scope.spawn(build);
                    (build(), other.join().unwrap())
                });
                let (first, second) = if first.pool().broadcast(|_| allowed_cpus())[0] == a {
                    (first, second)
                } else {
                    (second, first)
                };
                assert_masks(&first, a);
                assert_masks(&second, b);

                // The newcomer runs independently while both original pools remain live.
                let extra = build_pool(&pools, topology, 1);
                let retained = Arc::clone(&first);
                drop(first);
                assert_masks(&extra, cpus);
                assert_masks(&retained, a);
                assert_masks(&second, b);

                // Releasing the last clone lets the newcomer take the vacated cache.
                drop(retained);
                assert_masks(&extra, a);
                assert_masks(&second, b);

                // A single remaining pool can again use the whole host.
                drop(extra);
                assert_masks(&second, cpus);
                drop(second.local_in(topology.domain_of(b[0]).unwrap()).unwrap());
                let extra = build();
                assert_masks(&extra, a);
                assert_masks(&second, b);
            });
        }

        #[test]
        #[cfg_attr(miri, ignore)]
        fn pools_keep_their_split_during_overflow() {
            with_pools(|pools, cpus| {
                let (a, b) = cpus.split_at(cpus.len() / 2);
                let topology = cache_layout(a, b);
                let first = build_pool(&pools, topology, a.len());
                let second = build_pool(&pools, topology, b.len());

                // A temporary pool cannot make the first two pools take the same home.
                let extra = build_pool(&pools, topology, 2);
                assert_masks(&extra, cpus);
                drop(first.local_in(0).unwrap());
                assert!(second.local_in(0).is_none());
                drop(second.local_in(1).unwrap());
                drop(extra.local_in(0).unwrap());
                assert_masks(&extra, a);

                // Both homes remain usable when the extra pool leaves.
                drop(extra);
                assert_masks(&first, a);
                assert_masks(&second, b);
            });
        }

        #[test]
        #[cfg_attr(miri, ignore)]
        fn pools_recover_when_an_original_pool_leaves() {
            with_pools(|pools, cpus| {
                let (a, b) = cpus.split_at(cpus.len() / 2);
                let topology = cache_layout(a, b);
                let first = build_pool(&pools, topology, a.len());
                let second = build_pool(&pools, topology, b.len());
                let extra = build_pool(&pools, topology, 2);

                // An independent pool can run locally even in an occupied cache.
                drop(first.local_in(0).unwrap());
                let work = extra.local_in(0).unwrap();
                assert_masks(&first, a);
                assert_masks(&second, b);
                assert_masks(&extra, a);

                // The freed cache can take the extra pool without waiting for the call.
                drop(second);
                assert_masks(&first, a);
                assert_masks(&extra, b);
                assert!(extra.local_in(1).is_none());

                // The group can take a new home once its old call releases it.
                drop(work);
                assert!(extra.local_in(0).is_none());
                assert!(extra.local_in(1).is_some());
            });
        }

        #[test]
        #[cfg_attr(miri, ignore)]
        fn pools_recover_from_startup_overflow() {
            with_pools(|pools, cpus| {
                let (a, b) = cpus.split_at(cpus.len() / 2);
                let topology = cache_layout(a, b);

                // The first pool fills the host. Neither newcomer has ever had a share.
                let full = build_pool(&pools, topology, cpus.len());
                let first = build_pool(&pools, topology, a.len());
                let second = build_pool(&pools, topology, b.len());
                drop(first.local_in(0).unwrap());
                drop(second.local_in(0).unwrap());
                assert_masks(&first, a);
                assert_masks(&second, a);

                // Another failed attempt leaves both temporary homes intact.
                drop(build_pool(&pools, topology, 1));
                assert_masks(&first, a);
                assert_masks(&second, a);

                // Both pools can fit once the original pool leaves.
                drop(full);
                assert_masks(&first, a);
                assert_masks(&second, b);
                assert!(second.local_in(0).is_none());
                assert!(second.local_in(1).is_some());

                // The first pool's home fit the split and outlives its share.
                drop(second);
                assert_masks(&first, a);
            });
        }

        #[test]
        #[cfg_attr(miri, ignore)]
        fn pools_without_a_split_can_still_take_homes() {
            with_pools(|pools, cpus| {
                let (a, b) = cpus.split_at(cpus.len() / 2);
                let topology = cache_layout(a, b);

                // These pools never fit together. Each can home a group in the same cache.
                let first = build_pool(&pools, topology, a.len() + 1);
                let second = build_pool(&pools, topology, b.len());
                drop(first.local_in(0).unwrap());
                drop(second.local_in(0).unwrap());
                assert_masks(&second, a);
                let masks = first.pool().broadcast(|_| allowed_cpus());
                assert!(masks[..a.len()].iter().all(|mask| mask == a));
                assert_eq!(masks[a.len()], b);
            });
        }

        #[test]
        #[cfg_attr(miri, ignore)]
        fn pools_reclaim_spares_during_overflow() {
            with_pools(|pools, cpus| {
                let (a, b) = cpus.split_at(cpus.len() / 2);
                let topology = cache_layout(a, b);

                // Two single-worker pools take one spare each before the extra pool joins.
                let first = build_pool(&pools, topology, a.len() - 1);
                let second = build_pool(&pools, topology, b.len() - 1);
                let third = build_pool(&pools, topology, 1);
                let fourth = build_pool(&pools, topology, 1);
                let _extra = build_pool(&pools, topology, cpus.len());
                assert_masks(&first, &a[..a.len() - 1]);
                assert_masks(&second, &b[..b.len() - 1]);

                // Each cache regains its spare while the extra pool runs independently.
                drop(third);
                assert_masks(&first, a);
                assert_masks(&second, &b[..b.len() - 1]);
                drop(fourth);
                assert_masks(&second, b);
                drop(second);
                assert_masks(&first, cpus);
            });
        }

        #[test]
        #[cfg_attr(miri, ignore)]
        fn pools_skip_unchanged_shares() {
            with_pools(|pools, cpus| {
                let (a, b) = cpus.split_at(cpus.len() / 2);
                let topology = cache_layout(a, b);
                let first = build_pool(&pools, topology, a.len());
                let second = build_pool(&pools, topology, b.len() - 1);
                assert_masks(&first, a);

                // Narrow the workers' masks so even a redundant write becomes visible.
                first.pool().broadcast(|_| restrict_to(&a[..1]));
                let third = build_pool(&pools, topology, 1);
                assert_masks(&third, &b[b.len() - 1..]);
                assert_masks(&first, &a[..1]);
                drop(third);
                assert_masks(&second, b);
                assert_masks(&first, &a[..1]);

                // An actual change still reaches the worker.
                drop(second);
                assert_masks(&first, cpus);
            });
        }

        /// Workers can use the rest of their cache until a later pool needs those CPUs.
        #[test]
        #[cfg_attr(miri, ignore)]
        fn pools_share_spare_cpus_with_callers() {
            with_pools(|pools, cpus| {
                let (a, b) = cpus.split_at(cpus.len() / 2);
                let topology = cache_layout(a, b);

                // Leave one spare CPU in each cache. A single worker stays unhomed.
                let first = build_pool(&pools, topology, a.len() - 1);
                let second = build_pool(&pools, topology, b.len() - 1);
                assert_eq!(first.local_in(0).is_some(), a.len() > 2);
                assert_eq!(second.local_in(1).is_some(), b.len() > 2);
                assert_masks(&first, a);
                assert_masks(&second, b);

                // Two single-worker pools take one spare each.
                let third = build_pool(&pools, topology, 1);
                let fourth = build_pool(&pools, topology, 1);
                let (a_spare, a_used) = a.split_last().unwrap();
                let (b_spare, b_used) = b.split_last().unwrap();
                assert_masks(&first, a_used);
                assert_masks(&second, b_used);
                assert_masks(&third, &[*a_spare]);
                assert_masks(&fourth, &[*b_spare]);

                // A job retains its pool even after the strategy and builder go away.
                let job = third.wide();
                drop(third);
                drop(pools);
                assert_masks(&first, a_used);
                drop(job);
                assert_masks(&first, a);
                drop(fourth);
                assert_masks(&second, b);
            });
        }

        /// A home can cover an extra CPU needed by its pool's floating worker.
        #[test]
        #[cfg_attr(miri, ignore)]
        fn floating_workers_stay_in_their_pool() {
            with_pools(|pools, cpus| {
                // Six CPUs in the first cache give a group of five and one floating worker.
                let (a, b) = cpus.split_at(cpus.len() - 2);
                let mut cache = a.to_vec();
                cache.extend(
                    (0..CPU_SETSIZE)
                        .filter(|cpu| !cpus.contains(cpu))
                        .take(6 - a.len()),
                );
                let topology = cache_layout(&cache, b);
                let first = if a.len() == 6 {
                    build_pool(&pools, topology, 6)
                } else {
                    // Model a wider creator on smaller hosts. The workers still inherit
                    // only real CPUs, so every affinity request is checked by Linux.
                    let allowed = cpu_set(cache.iter().chain(b).copied());
                    let width = Groups::group_width(topology, &allowed, Capacity::Cpus).unwrap();
                    let mut first = synthetic(&[width, 6 - width]);
                    let groups = Arc::get_mut(&mut first).unwrap();
                    groups.affinity = Some((topology, allowed));
                    groups.capacity = Capacity::Cpus;
                    groups.can_home = true;
                    groups.pool().broadcast(|_| start_mask(topology, Capacity::Cpus, None));
                    pools.register(&first);
                    first
                };

                // The second builder sees only the smaller domain.
                restrict_to(b);
                let second = build_pool(&pools, topology, b.len());

                // No CPUs remain outside the home. The floater must stay in its pool.
                assert_eq!(first.pool().group_widths(), [5, 1]);
                drop(first.local_in(0).unwrap());
                assert_masks(&first, a);
                assert_masks(&second, b);
            });
        }

        /// Group widths account for the building thread's allowed CPUs. If no domain has two
        /// allowed CPUs, the pool has one unhomed group.
        #[test]
        #[cfg_attr(miri, ignore)]
        fn build_sizes_groups_by_allowed_cpus() {
            let cpus = allowed_cpus();
            if cpus.len() < 4 {
                return;
            }

            // A domain of three CPUs and a domain of the rest.
            let lists: Vec<(usize, String)> = cpus
                .iter()
                .enumerate()
                .map(|(index, &cpu)| (cpu, if index < 3 { "a" } else { "b" }.to_string()))
                .collect();
            let topology: &'static Topology =
                Box::leak(Box::new(Topology::from_lists(&lists).unwrap()));

            // Build with two allowed CPUs in domain a, then with one allowed CPU in each domain.
            let inherited = thread_affinity().expect("affinity mask must be readable");
            restrict_to(&cpus[..2]);
            let narrowed =
                build_on_host(
                    Some(topology),
                    ThreadPoolBuilder::new(NZUsize!(5)),
                    Capacity::Cores,
                ).unwrap();
            restrict_to(&[cpus[0], cpus[3]]);
            let scattered =
                build_on_host(
                    Some(topology),
                    ThreadPoolBuilder::new(NZUsize!(5)),
                    Capacity::Cores,
                ).unwrap();
            assert!(set_thread_affinity(&inherited), "the mask must be restored");

            // The first build sizes groups of two, and the second gets one unhomed group.
            let widths: Vec<usize> = narrowed.groups().iter().map(Group::width).collect();
            assert_eq!(widths, vec![2, 2, 1]);
            assert!(narrowed.affinity.is_some());
            let widths: Vec<usize> = scattered.groups().iter().map(Group::width).collect();
            assert_eq!(widths, vec![5]);
            assert!(scattered.current_domain().is_none());
        }

        /// Fixed homes require an exact partition of the workers the registry can create.
        #[test]
        #[cfg_attr(miri, ignore)]
        fn fixed_homes_use_effective_worker_count() {
            // Exercise exact partitions and requests that can be capped by the registry.
            let allowed = allowed_cpus();
            let limit = crate::rayon::THREADS_MAX;
            let cases = [
                (4, 2, 4),
                (15, 5, 16),
                (limit + 1, limit.div_ceil(2), limit + 1),
                (limit, limit / 3, limit + 1),
            ];
            for (count, domain_width, requested) in cases {
                if allowed.len() < count || domain_width < 2 {
                    continue;
                }

                // Build under a known domain layout and restore the caller before checking it.
                let cpus = &allowed[..count];
                let lists: Vec<_> = cpus
                    .iter()
                    .enumerate()
                    .map(|(index, &cpu)| (cpu, (index / domain_width).to_string()))
                    .collect();
                let topology = Box::leak(Box::new(Topology::from_lists(&lists).unwrap()));
                let inherited = thread_affinity().expect("affinity mask must be readable");
                restrict_to(cpus);
                let built =
                    build_on_host(
                        Some(topology),
                        ThreadPoolBuilder::new(NZUsize!(requested)),
                        Capacity::Cores,
                    );
                assert!(set_thread_affinity(&inherited), "the mask must be restored");
                let groups = Arc::new(built.unwrap());

                // Only full-width groups can acquire fixed homes.
                let width = groups.groups()[0].width();
                assert!(
                    groups
                        .groups()
                        .iter()
                        .all(|group| group.home().is_none() || group.width() == width),
                    "a fixed home must have the full group width"
                );
                if groups.pool().current_num_threads() == count {
                    assert_eq!(width, domain_width);
                    for (index, group) in groups.groups().iter().enumerate() {
                        assert_eq!(group.home(), topology.domain_of(cpus[index * domain_width]));
                    }
                }

                // A call from the last domain must still receive a full-width group.
                Groups::fake_domain(topology.domain_of(cpus[count - 1]));
                let lease = groups.local().unwrap();
                Groups::fake_domain(None);
                assert_eq!(groups.groups()[lease.group()].width(), width);
            }
        }

        /// When the building thread's CPUs split evenly over the domains and the pool has one
        /// worker per CPU, each group is homed permanently in its own domain, and its workers run
        /// within that domain's CPUs.
        #[test]
        #[cfg_attr(miri, ignore)]
        fn partition_homes_groups_at_build() {
            let Some((topology, a, b)) = split_topology() else {
                return;
            };

            // Build with exactly the split CPUs allowed and one worker per CPU.
            let inherited = thread_affinity().expect("affinity mask must be readable");
            restrict_to(&[a.as_slice(), b.as_slice()].concat());
            let groups = build_on_host(
                Some(topology),
                ThreadPoolBuilder::new(NZUsize!(a.len() + b.len())), Capacity::Cores,
            )
            .unwrap();
            assert!(set_thread_affinity(&inherited), "the mask must be restored");

            // Each group is homed in its own domain, and its workers run on that domain's CPUs.
            assert_eq!(groups.pool().group_widths(), vec![a.len(), b.len()]);
            let homes: Vec<_> = groups.groups().iter().map(Group::home).collect();
            assert_eq!(
                homes,
                vec![topology.domain_of(a[0]), topology.domain_of(b[0])]
            );
            let masks = groups.pool().broadcast(|_| allowed_cpus());
            let (first, second) = masks.split_at(a.len());
            assert!(first.iter().all(|mask| *mask == a));
            assert!(second.iter().all(|mask| *mask == b));
        }

        /// Once a group takes its first home, its workers request that domain's CPUs and the
        /// floating worker requests the rest. A later caller from another domain changes neither.
        #[test]
        #[cfg_attr(miri, ignore)]
        fn floating_workers_exclude_established_homes() {
            let Some((topology, a, b)) = split_topology() else {
                return;
            };
            let inherited = allowed_cpus();
            let width = a.len();
            let groups = Arc::new(
                build_on_host(
                    Some(topology),
                    ThreadPoolBuilder::new(NZUsize!(width + 1)),
                    Capacity::Cores,
                )
                    .unwrap(),
            );
            assert_eq!(groups.pool().group_widths(), vec![width, 1]);

            // Domain b homes the full group, and a later call from domain a changes no mask.
            for home in [&b, &a] {
                Groups::fake_domain(topology.domain_of(home[0]));
                let lease = groups.local();
                assert_eq!(lease.is_some(), home == &b);
                Groups::fake_domain(None);
                assert_eq!(groups.groups()[0].home(), topology.domain_of(b[0]));

                // Each worker runs broadcasts in the order they were queued, so it reads its mask
                // after applying its requested one.
                let masks = groups.pool().broadcast(|_| allowed_cpus());
                for mask in &masks[..width] {
                    assert_eq!(mask, &b);
                }
                let floating: Vec<_> = inherited
                    .iter()
                    .copied()
                    .filter(|cpu| !b.contains(cpu))
                    .collect();
                assert_eq!(masks[width], floating);
                drop(lease);
            }
        }

        /// Regression test for https://github.com/commonwarexyz/monorepo/pull/6549.
        /// Linux can accept a home but leave every worker on the same CPU.
        #[test]
        #[cfg_attr(miri, ignore)]
        fn pr_6549_regression() {
            // Model two CPUs that went offline after startup. IDs beyond the host's
            // possible CPUs let Linux trim the real requests without changing the host.
            let [x, y] = [CPU_SETSIZE - 2, CPU_SETSIZE - 1];
            let last = std::fs::read_to_string("/sys/devices/system/cpu/possible")
                .ok()
                .and_then(|list| list.trim().rsplit([',', '-']).next()?.parse::<usize>().ok());
            if last.is_none_or(|cpu| cpu >= x) {
                return;
            }

            // Give both workers a startup mask that includes the two missing CPUs.
            with_pools(|_, cpus| {
                let pool = ThreadPoolBuilder::new(NZUsize!(2)).build().unwrap();
                let inherited = cpu_set(cpus.iter().copied().chain([x, y]));
                let home = cpu_set([cpus[0], x]);
                let mut domain = Domain::new(cpus.to_vec());
                domain.cores.push(cpus[..2].to_vec());
                domain.cores.extend(cpus[2..].iter().map(|&cpu| vec![cpu]));
                let smt = Topology::from_domains(vec![domain]).unwrap();
                let topology = cache_layout(cpus, &[]);
                pool.broadcast(|_| {
                    // The write succeeds even though the group loses its second CPU.
                    MASK.set(WorkerMask::Ready(Some(inherited)));
                    assert!(set_thread_affinity(&home), "the partial write must succeed");
                    assert_eq!(allowed_cpus(), [cpus[0]]);

                    // A second usable CPU in the share keeps both workers in the pool.
                    let share = cpu_set([cpus[0], cpus[1], x, y]);
                    apply_mask(topology, Capacity::Cpus, Some(home), 2, Some(share));
                    assert_eq!(allowed_cpus(), cpus[..2]);

                    // If Linux trims the share too, restore the worker's startup mask.
                    let narrow = cpu_set([cpus[0], x, y]);
                    apply_mask(topology, Capacity::Cpus, Some(home), 2, Some(narrow));
                    assert_eq!(allowed_cpus(), cpus);

                    // Linux rejects a home with no online CPUs. The share still works.
                    apply_mask(topology, Capacity::Cpus, Some(cpu_set([x, y])), 2, Some(share));
                    assert_eq!(allowed_cpus(), cpus[..2]);

                    // Two eligible siblings need another core even when both survive the write.
                    let share = cpu_set(cpus[..3].iter().copied());
                    let siblings = cpu_set(cpus[..2].iter().copied());
                    apply_mask(&smt, Capacity::Cores, Some(siblings), 2, Some(share));
                    assert_eq!(allowed_cpus(), cpus[..3]);
                    let partial = cpu_set([cpus[0], cpus[1], x]);
                    assert!(set_thread_affinity(&partial));
                    assert_eq!(allowed_cpus(), cpus[..2]);
                    apply_mask(&smt, Capacity::Cores, Some(partial), 2, Some(share));
                    assert_eq!(allowed_cpus(), cpus[..3]);
                });
            });
        }

        /// A worker applies a usable mask request within its inherited mask and falls back to the
        /// inherited mask when a request leaves it no CPU.
        #[test]
        #[cfg_attr(miri, ignore)]
        fn unusable_mask_restores_inherited_mask() {
            let Some((topology, _, b)) = split_topology() else {
                return;
            };
            let groups =
                build_on_host(
                    Some(topology),
                    ThreadPoolBuilder::new(NZUsize!(2)),
                    Capacity::Cores,
                ).unwrap();
            let requested = cpu_set(b.iter().copied());

            // On a worker, request a narrowing mask and then an empty one.
            let (inherited, narrowed, restored) = groups.pool().install(|| {
                let inherited = allowed_cpus();
                apply_mask(topology, Capacity::Cpus, Some(requested), 2, None);
                let narrowed = allowed_cpus();
                apply_mask(topology, Capacity::Cpus, Some(CpuSet::empty()), 1, None);
                (inherited, narrowed, allowed_cpus())
            });
            assert_eq!(narrowed, b);
            assert_eq!(restored, inherited);
        }

        /// A strategy with one group confines its workers to the group's first home. A later
        /// caller from another domain neither rehomes the group nor moves its workers.
        #[test]
        #[cfg_attr(miri, ignore)]
        fn single_group_keeps_first_home_mask() {
            let Some((topology, a, b)) = split_topology() else {
                return;
            };

            // A call from domain b homes the single group there.
            let groups = Arc::new(
                build_on_host(
                    Some(topology),
                    ThreadPoolBuilder::new(NZUsize!(a.len())),
                    Capacity::Cores,
                )
                    .unwrap(),
            );
            let domain_b = topology.domain_of(b[0]).unwrap();
            let domain_a = topology.domain_of(a[0]).unwrap();
            Groups::fake_domain(Some(domain_b));
            let lease = groups.local().unwrap();

            // Each worker runs broadcasts in the order they were queued, so it reads its mask
            // after confining itself.
            let masks: Vec<Vec<usize>> = groups.pool().broadcast_in(lease.group(), allowed_cpus);
            for mask in &masks {
                assert!(
                    mask.iter().all(|cpu| b.contains(cpu)),
                    "worker mask {mask:?} must be within {b:?}"
                );
            }
            drop(lease);

            // A caller from domain a gets no home, and its job runs on workers still within b.
            Groups::fake_domain(Some(domain_a));
            assert!(groups.local().is_none());
            let (lease, admitted) = groups.root();
            assert!(admitted);
            assert_eq!(lease.group(), 0);
            let masks: Vec<Vec<usize>> = groups.pool().broadcast_in(lease.group(), allowed_cpus);
            for mask in &masks {
                assert!(
                    mask.iter().all(|cpu| b.contains(cpu)),
                    "worker mask {mask:?} must remain within {b:?}"
                );
            }
            Groups::fake_domain(None);
        }

        /// A domain with fewer allowed CPUs than a full group has workers takes no home and moves
        /// no worker, while a domain with enough allowed CPUs takes one.
        #[test]
        #[cfg_attr(miri, ignore)]
        fn narrow_domain_takes_no_home() {
            let cpus = allowed_cpus();
            for narrow_width in [1, 2] {
                let Some(selected) = cpus.get(..narrow_width + 3) else {
                    continue;
                };

                // A domain of one or two CPUs beside a domain of three.
                let (narrow, wide) = selected.split_at(narrow_width);
                let lists: Vec<(usize, String)> = narrow
                    .iter()
                    .map(|&cpu| (cpu, "narrow".to_string()))
                    .chain(wide.iter().map(|&cpu| (cpu, "wide".to_string())))
                    .collect();
                let topology: &'static Topology =
                    Box::leak(Box::new(Topology::from_lists(&lists).unwrap()));

                // Pools of one full group, and of one full group plus a narrower remainder.
                for parallelism in [wide.len(), wide.len() + 1] {
                    let groups = Arc::new(
                        build_on_host(
                            Some(topology),
                            ThreadPoolBuilder::new(NZUsize!(parallelism)), Capacity::Cores,
                        )
                        .unwrap(),
                    );
                    assert_eq!(groups.groups()[0].width(), wide.len());

                    // A call from the narrow domain gets no group, no home is assigned, and no
                    // worker's mask changes.
                    Groups::fake_domain(topology.domain_of(narrow[0]));
                    let lease = groups.local();
                    Groups::fake_domain(None);
                    assert!(lease.is_none());
                    assert!(groups.groups().iter().all(|group| group.home().is_none()));
                    let masks = groups.pool().broadcast(|_| allowed_cpus());
                    assert!(masks.iter().all(|mask| mask == &cpus));

                    // A call from the wide domain homes a group there.
                    Groups::fake_domain(topology.domain_of(wide[0]));
                    let lease = groups.local();
                    Groups::fake_domain(None);
                    let lease = lease.expect("the wide domain must take a home");
                    assert_eq!(
                        groups.groups()[lease.group()].home(),
                        topology.domain_of(wide[0])
                    );
                }
            }
        }

        #[test]
        fn lazy_homing_requires_a_core_per_worker_within_the_share() {
            let mut narrow = Domain::new(vec![0, 1]);
            narrow.cores = vec![vec![0, 1]];
            let mut wide = Domain::new(vec![2, 3, 4]);
            wide.cores = vec![vec![2, 3], vec![4]];
            let topology = Box::leak(Box::new(Topology::from_domains(vec![narrow, wide]).unwrap()));
            let mut groups = synthetic(&[2]);
            // Supply the creator mask directly. The synthetic workers have no affinity
            // start handler, so mask requests cannot write a host affinity mask.
            let unshared = Arc::get_mut(&mut groups).unwrap();
            unshared.affinity = Some((topology, cpu_set(0..5)));
            unshared.can_home = true;
            assert!(groups.local_in(0).is_none(), "one creator core");

            groups.homing.lock().share = Some(cpu_set([2, 3]));
            assert!(groups.local_in(1).is_none(), "one core in the share");
            assert!(groups.groups[0].home().is_none(), "ineligible home");

            groups.homing.lock().share = Some(cpu_set([2, 3, 4]));
            assert!(groups.local_in(1).is_some(), "two cores in the share");
            assert_eq!(groups.groups[0].home(), Some(1));
        }

        /// Groups homed in domain `b`, their homing lease, and the CPUs of domains `a` and `b`.
        type Homed = (Arc<Groups>, Lease, Vec<usize>, Vec<usize>);

        /// Groups of `a.len()` workers over a split topology, with the group homed in domain `b`.
        fn homed() -> Option<Homed> {
            let (topology, a, b) = split_topology()?;
            let groups = Arc::new(
                build_on_host(
                    Some(topology),
                    ThreadPoolBuilder::new(NZUsize!(a.len())),
                    Capacity::Cores,
                )
                    .unwrap(),
            );
            Groups::fake_domain(topology.domain_of(b[0]));
            let lease = groups.local().unwrap();
            Groups::fake_domain(None);
            Some((groups, lease, a, b))
        }

        /// A thread that is not a worker of any `ThreadPool` is restricted to the group's home
        /// domain. Dropping the guard restores its original mask.
        #[test]
        #[cfg_attr(miri, ignore)]
        fn nudge_moves_caller_home_temporarily() {
            let Some((groups, lease, a, b)) = homed() else {
                return;
            };
            let original = allowed_cpus();
            Groups::fake_domain(groups.affinity.unwrap().0.domain_of(a[0]));
            let nudge = groups.nudge(lease.group());
            Groups::fake_domain(None);
            assert!(nudge.is_some());
            assert_eq!(allowed_cpus(), b);
            drop(nudge);
            assert_eq!(allowed_cpus(), original);
        }

        /// A caller already in the home domain, a caller whose mask excludes the home, and a call
        /// on a group without a home all leave the caller's mask unchanged.
        #[test]
        #[cfg_attr(miri, ignore)]
        fn nudge_leaves_caller_in_place() {
            let Some((groups, lease, a, b)) = homed() else {
                return;
            };
            let topology = groups.affinity.unwrap().0;
            let original = allowed_cpus();

            // A caller already in the home domain stays in place.
            Groups::fake_domain(topology.domain_of(b[0]));
            assert!(groups.nudge(lease.group()).is_none());
            Groups::fake_domain(None);
            assert_eq!(allowed_cpus(), original);

            // A caller whose mask excludes the home stays in place.
            let inherited = thread_affinity().expect("affinity mask must be readable");
            restrict_to(&a);
            Groups::fake_domain(topology.domain_of(a[0]));
            assert!(groups.nudge(lease.group()).is_none());
            Groups::fake_domain(None);
            assert_eq!(allowed_cpus(), a);
            assert!(set_thread_affinity(&inherited), "the mask must be restored");

            // A group without a home leaves the caller in place.
            let unhomed =
                build_on_host(
                    Some(topology),
                    ThreadPoolBuilder::new(NZUsize!(2)),
                    Capacity::Cores,
                ).unwrap();
            Groups::fake_domain(topology.domain_of(a[0]));
            assert!(unhomed.nudge(0).is_none());
            Groups::fake_domain(None);
            drop(lease);
        }

        /// Workers of another `ThreadPool` keep their masks because that pool owns their placement.
        #[test]
        #[cfg_attr(miri, ignore)]
        fn nudge_leaves_foreign_workers_in_place() {
            let Some((groups, lease, a, _)) = homed() else {
                return;
            };
            let other =
                build_on_host(None, ThreadPoolBuilder::new(NZUsize!(1)), Capacity::Cores).unwrap();
            let group = lease.group();
            let caller = Arc::clone(&groups);
            let (moved, before, after) = other.pool().install(move || {
                let before = allowed_cpus();
                Groups::fake_domain(caller.affinity.unwrap().0.domain_of(a[0]));
                let nudge = caller.nudge(group);
                Groups::fake_domain(None);
                (nudge.is_some(), before, allowed_cpus())
            });
            assert!(!moved);
            assert_eq!(before, after);
            drop(lease);
        }

        /// The CPUs the thread at `task`, a `/proc/thread-self` target, may use.
        fn cpus_of(task: &std::path::Path) -> Vec<usize> {
            let path = std::path::Path::new("/proc").join(task).join("status");
            let status = std::fs::read_to_string(path).expect("thread status must be readable");
            let list = status
                .lines()
                .find_map(|line| line.strip_prefix("Cpus_allowed_list:"))
                .expect("thread status must list its allowed CPUs");
            list.trim()
                .split(',')
                .flat_map(|range| {
                    let (first, last) = range.split_once('-').unwrap_or((range, range));
                    first.parse::<usize>().unwrap()..=last.parse::<usize>().unwrap()
                })
                .collect()
        }

        /// A Local strategy call waits in its group's home domain, and a panicking call still
        /// restores the caller's mask. A sort from outside the pool is placed on one group, and
        /// the first call at a call site runs in parallel.
        #[test]
        #[cfg_attr(miri, ignore)]
        fn local_panic_restores_caller_mask() {
            let Some((groups, lease, a, b)) = homed() else {
                return;
            };
            drop(lease);

            // A strategy over groups homed in domain b, called from domain a.
            let strategy = crate::Rayon::with_groups(Arc::clone(&groups));
            let caller = std::fs::read_link("/proc/thread-self").expect("thread-self must resolve");
            let original = allowed_cpus();
            let during = Mutex::new(None);
            Groups::fake_domain(groups.affinity.unwrap().0.domain_of(a[0]));

            // The sort's comparator records the caller's CPUs from a worker and then panics.
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let mut items: Vec<u64> = (0..1024).collect();
                strategy.sort_by(&mut items, |_, _| {
                    during.lock().get_or_insert_with(|| cpus_of(&caller));
                    panic!("the comparator panics");
                });
            }));
            Groups::fake_domain(None);

            // The caller's mask was restricted to the home during the sort and restored on unwind,
            // and the panicking call released its lease.
            assert!(result.is_err());
            assert_eq!(during.into_inner(), Some(b));
            assert_eq!(allowed_cpus(), original);
            assert!(
                groups
                    .groups()
                    .iter()
                    .all(|group| group.state.lock().in_flight() == 0),
                "a panicking placed call must release its leases"
            );
        }
    }
}
