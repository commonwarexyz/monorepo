//! Places a call's work on groups of workers that prefer the calling thread's last-level cache.
//!
//! Threads in different last-level cache (LLC) domains pay far more to exchange cache lines than
//! threads in one domain, and the scheduler does not know which threads share data.
//!
//! A strategy therefore splits its pool's workers into groups sized from the domain with the most
//! allowed physical cores (the cores of the CPUs the building thread may use, counting SMT siblings
//! once). A call runs its work on one group as Local work, or on the whole pool as Wide work.
//!
//! A host with one domain leaves nowhere to move work, so its pools are one unhomed group that
//! tracks no claims and writes no mask.
//!
//! # Homes
//!
//! A group's home is the domain whose allowed CPUs its workers request. Groups without a home float
//! over the CPUs left outside the homes when those hold a core per floating worker, and otherwise
//! keep their original masks. Every request stays within the worker's inherited mask, and the
//! operating system may reject it, so placement is advisory.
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
//! permanently home an idle group there, if the pool's initial mask is known and allows a core in
//! that domain for each of the group's workers. Those workers apply the request asynchronously.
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
//! When the pool has one worker per allowed core and those cores split evenly across two or more
//! domains of at least two cores each, every group instead takes a fixed home at startup. Its
//! workers request their masks, which hold every allowed CPU of the domain, before running jobs,
//! and no workers float.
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
//! # Planned groups
//!
//! A strategy built from an explicit plan has exactly the planned groups, in worker order, each as
//! wide as planned and homed in the domain of its CPUs. Widths may differ, and several groups may
//! share a domain. Homes are fixed at startup and no group takes one on demand. A group too narrow
//! for Local work takes neither Local calls nor root admissions. Local work from a domain goes to
//! the least loaded group homed there. A job submitted from outside the pool is admitted by the
//! least loaded group homed in its submitter's domain that has admitted fewer jobs than it has
//! workers, and otherwise by the least loaded group with room, ties going home. Like any root, it
//! is queued for the whole pool and wakes its group first. A single planned group tracks no
//! claims. A plan whose widths do not sum to the pool's workers is one unhomed group, as is a plan
//! for a building thread that may use two or more cores in fewer than two domains or without a
//! known topology, unless the plan forces its masks: its groups then keep their widths and masks,
//! without home domains.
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
//! highest-level Data or Unified cache leaf. A domain is a CPU list that every CPU it names reports
//! as its own, so a CPU with a missing or malformed list, or one that its domain's CPUs disagree
//! on, belongs to no domain. A core is an SMT sibling list that every CPU it names reports as its
//! own within one domain, and any other CPU is a core of its own. On non-Linux platforms, under
//! Miri, and on machines whose possible-CPU count exceeds `cpu_set_t`'s capacity (where the
//! affinity mask cannot be read), a strategy is one unhomed group and never writes a mask.
//!
//! Every written mask, including a restored one, comes from an earlier read and omits CPUs that
//! were offline then. Linux 6.2 and newer can keep a written mask across cpuset changes, so a
//! restored caller and its later threads may not gain added CPUs. Older kernels can replace a
//! written mask with the cpuset's effective CPUs, undoing a group's confinement.
//!
//! A pool's workers keep the mask of the thread that creates the pool, and its groups are sized
//! from that mask. To share a host between pools, create each pool from a thread pinned to the
//! CPUs meant for it. A pool created from inside a job or a strategy call gets only the CPUs that
//! thread was kept to. On a homed worker, or during a call that moved its caller, that is one
//! domain, and on a floating worker it is the CPUs outside the homes.

use crate::ThreadPool;
use commonware_utils::sync::Mutex;
use std::{
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    thread::ThreadId,
};

/// The fewest cores the building thread must be allowed in one domain before groups use one fewer
/// worker to leave room for other threads. Smaller domains keep the worker because it is a larger
/// share of their capacity.
#[cfg(target_os = "linux")]
const SLACK_FROM: usize = 6;

cfg_if::cfg_if! {
    if #[cfg(target_os = "linux")] {
        /// Byte size of `cpu_set_t`, as passed to the affinity syscalls.
        const CPU_SET_BYTES: usize = std::mem::size_of::<libc::cpu_set_t>();

        /// Number of CPUs a `cpu_set_t` can represent.
        const CPU_SETSIZE: usize = libc::CPU_SETSIZE as usize;

        /// A safe wrapper over the CPU affinity mask `libc::cpu_set_t`.
        #[derive(Clone, Copy)]
        struct CpuSet(libc::cpu_set_t);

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

            /// The CPUs in both sets.
            fn intersection(&self, other: &Self) -> Self {
                let mut mask = Self::empty();
                for cpu in self.cpus().filter(|&cpu| other.contains(cpu)) {
                    mask.set(cpu);
                }
                mask
            }

            /// The CPUs in this set but not in `other`.
            fn difference(&self, other: &Self) -> Self {
                let mut mask = Self::empty();
                for cpu in self.cpus().filter(|&cpu| !other.contains(cpu)) {
                    mask.set(cpu);
                }
                mask
            }

            /// Whether the set is empty.
            fn is_empty(&self) -> bool {
                self.cpus().next().is_none()
            }

            /// The set from a sysfs CPU list such as `0-7,16-23`, or `None` when the list is
            /// empty, malformed, or names a CPU at or past `CPU_SETSIZE`.
            fn parse(list: &str) -> Option<Self> {
                let mut set = Self::empty();
                for part in list.trim().split(',') {
                    let (first, last) = match part.split_once('-') {
                        Some((first, last)) => (first.parse().ok()?, last.parse().ok()?),
                        None => {
                            let cpu = part.parse().ok()?;
                            (cpu, cpu)
                        }
                    };
                    if first > last || last >= CPU_SETSIZE {
                        return None;
                    }
                    for cpu in first..=last {
                        set.set(cpu);
                    }
                }
                (!set.is_empty()).then_some(set)
            }
        }

        impl PartialEq for CpuSet {
            fn eq(&self, other: &Self) -> bool {
                // SAFETY: both sets are valid cpu_set_t values.
                unsafe { libc::CPU_EQUAL(&self.0, &other.0) }
            }
        }

        impl Eq for CpuSet {}

        /// The CPUs of one last-level cache domain.
        pub(crate) struct Domain {
            /// The domain's CPUs, in ascending order.
            cpus: Box<[usize]>,
        }

        impl Domain {
            /// The domain of `cpus`, each below `CPU_SETSIZE`.
            fn new(mut cpus: Vec<usize>) -> Self {
                cpus.sort_unstable();
                cpus.dedup();
                Self {
                    cpus: cpus.into_boxed_slice(),
                }
            }

            /// The domain's CPUs, in ascending order.
            #[commonware_macros::stability(ALPHA)]
            pub(crate) fn cpus(&self) -> &[usize] {
                &self.cpus
            }

            /// The domain's CPUs that `allowed` also contains, and how many there are. The scan
            /// tests one bit per CPU in this domain.
            fn within(&self, allowed: &CpuSet) -> (CpuSet, usize) {
                let mut both = CpuSet::empty();
                let mut count = 0usize;
                for &cpu in &self.cpus {
                    if allowed.contains(cpu) {
                        both.set(cpu);
                        count += 1;
                    }
                }
                (both, count)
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

        /// The process-wide topology, detected on first use, or `None` when sysfs is unreadable,
        /// `Topology::from_entries` rejects what it holds, or the code runs under Miri. Every
        /// affinity syscall needs a topology, so Miri makes none and reads no sysfs.
        pub(crate) fn topology() -> Option<&'static Topology> {
            static TOPOLOGY: OnceLock<Option<Topology>> = OnceLock::new();
            TOPOLOGY
                .get_or_init(|| {
                    if cfg!(miri) {
                        return None;
                    }
                    Topology::from_sysfs("/sys/devices/system/cpu".as_ref())
                })
                .as_ref()
        }

        /// The host's last-level cache domains and SMT cores.
        pub(crate) struct Topology {
            /// Domain of each CPU, or `None` for a CPU whose cache topology was unreadable at
            /// detection time. A thread on such a CPU, or on one past the end of the table, has no
            /// domain, because a guessed domain could move its work away from its cache.
            cpu_to_domain: Box<[Option<u16>]>,

            /// Each domain's CPUs, indexed by domain.
            domains: Box<[Domain]>,

            /// The core of each CPU, as the lowest CPU among its SMT siblings, indexed by CPU. A
            /// CPU past the end is a core of its own.
            cores: Box<[usize]>,
        }

        /// A planned group's home domain, if its CPUs lie in one, and the mask its workers request,
        /// if any of its CPUs is allowed.
        #[commonware_macros::stability(ALPHA)]
        type PlannedHome = (Option<u16>, Option<CpuSet>);

        /// A permanent assignment of one group to each domain with allowed CPUs, used when the
        /// allowed cores split evenly into those domains and the pool has exactly that many
        /// workers.
        struct Partition {
            /// The workers per group, equal to each domain's allowed core count.
            width: usize,

            /// Each group's home domain and the allowed CPUs of that domain, in group order.
            homes: Box<[(u16, CpuSet)]>,
        }

        impl Topology {
            /// Partitions `parallelism` workers across the domains containing `allowed` CPUs, or
            /// returns `None` unless there are at least two such domains, all with the same allowed
            /// core count of at least two, every allowed CPU belongs to a domain, and there is one
            /// worker per allowed core. A home holds every allowed CPU of its domain, SMT siblings
            /// included.
            fn partition(&self, allowed: &CpuSet, parallelism: usize) -> Option<Partition> {
                let mut width = 0;
                let mut homes = Vec::new();
                for (index, domain) in self.domains.iter().enumerate() {
                    let (mask, count) = domain.within(allowed);
                    if count == 0 {
                        continue;
                    }
                    let cores = self.cores_in(&mask);
                    if width == 0 {
                        width = cores;
                    } else if cores != width {
                        return None;
                    }
                    homes.push((u16::try_from(index).ok()?, mask));
                }
                let exact = homes.len() > 1
                    && width > 1
                    && homes.len() * width == parallelism
                    && self.cores_in(allowed) == parallelism
                    && allowed.cpus().all(|cpu| self.domain_of(cpu).is_some());
                exact.then(|| Partition {
                    width,
                    homes: homes.into_boxed_slice(),
                })
            }

            /// Returns masks for homed groups and the remaining CPUs for floating workers. A group
            /// floats if it has no home. Returns no floating mask when fewer cores remain than
            /// there are floating workers.
            fn reservations(
                &self,
                allowed: &CpuSet,
                groups: impl IntoIterator<Item = (usize, Option<u16>)>,
            ) -> (Vec<Option<CpuSet>>, Option<CpuSet>) {
                let mut reserved = CpuSet::empty();
                let mut floating = 0;
                let homes = groups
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
                let remainder = allowed.difference(&reserved);
                (homes, (self.cores_in(&remainder) >= floating).then_some(remainder))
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

            /// The topology of `domains`, each a list of CPUs, in domain order, with `cores`
            /// giving each CPU's core. Returns `None` when there is no domain, a CPU is at or past
            /// `CPU_SETSIZE`, two domains share a CPU, or there are more domains than a `u16`
            /// can index.
            fn new(domains: Vec<Vec<usize>>, cores: Vec<usize>) -> Option<Self> {
                let max_cpu = domains.iter().flatten().copied().max()?;
                if max_cpu >= CPU_SETSIZE
                    || cores.iter().any(|&core| core >= CPU_SETSIZE)
                    || domains.len() > usize::from(u16::MAX) + 1
                {
                    return None;
                }
                let mut table: Vec<Option<u16>> = vec![None; max_cpu + 1];
                for (index, cpus) in domains.iter().enumerate() {
                    let index = u16::try_from(index).ok()?;
                    for &cpu in cpus {
                        if table[cpu].replace(index).is_some_and(|other| other != index) {
                            return None;
                        }
                    }
                }
                Some(Self {
                    cpu_to_domain: table.into_boxed_slice(),
                    domains: domains.into_iter().map(Domain::new).collect(),
                    cores: cores.into_boxed_slice(),
                })
            }

            /// Builds the topology from `(cpu, last-level cache CPUs, SMT siblings)` entries. A
            /// domain is a cache list that every CPU it names reports as its own, so a CPU without
            /// an entry, without a cache list, missing from its own list, or naming a list another
            /// CPU of it disagrees with has no domain. Likewise, a sibling list is a core only when
            /// every CPU it names reports it and lies in one domain, and any other CPU is a core of
            /// its own. Domains are ordered by lowest CPU. Returns `None` when no domain remains or
            /// a CPU is at or past `CPU_SETSIZE`, since no mask could hold it.
            fn from_entries(entries: &[(usize, Option<CpuSet>, Option<CpuSet>)]) -> Option<Self> {
                if entries.iter().any(|(cpu, _, _)| *cpu >= CPU_SETSIZE) {
                    return None;
                }
                let max_cpu = entries.iter().map(|(cpu, _, _)| *cpu).max()?;
                let mut reported: Vec<Option<CpuSet>> = vec![None; max_cpu + 1];
                let mut siblings: Vec<Option<CpuSet>> = vec![None; max_cpu + 1];
                for (cpu, llc, threads) in entries {
                    reported[*cpu] = llc.filter(|llc| llc.contains(*cpu));
                    siblings[*cpu] = threads.filter(|threads| threads.contains(*cpu));
                }

                // A list every CPU it names agrees on is reported by its lowest CPU, so checking
                // each list there accepts every domain once, in order of lowest CPU. Each CPU
                // reports one list containing itself, so accepted domains are disjoint.
                let agreed = |lists: &[Option<CpuSet>], cpu: usize, list: &CpuSet| {
                    list.cpus().next() == Some(cpu)
                        && list
                            .cpus()
                            .all(|peer| lists.get(peer).copied().flatten() == Some(*list))
                };
                let mut domains: Vec<CpuSet> = Vec::new();
                let mut in_domain = CpuSet::empty();
                for (cpu, llc) in reported.iter().enumerate() {
                    if let Some(llc) = llc.filter(|llc| agreed(&reported, cpu, llc)) {
                        domains.push(llc);
                        for member in llc.cpus() {
                            in_domain.set(member);
                        }
                    }
                }

                // A CPU in a domain reports that domain's list, so a core lies within one domain
                // when its lowest CPU is in a domain whose list holds every sibling.
                let mut cores: Vec<usize> = (0..=max_cpu).collect();
                for (cpu, threads) in siblings.iter().enumerate() {
                    let Some(threads) = threads.filter(|threads| agreed(&siblings, cpu, threads))
                    else {
                        continue;
                    };
                    let within = in_domain.contains(cpu)
                        && reported[cpu]
                            .is_some_and(|llc| threads.cpus().all(|peer| llc.contains(peer)));
                    if within {
                        for peer in threads.cpus() {
                            cores[peer] = cpu;
                        }
                    }
                }
                Self::new(
                    domains.iter().map(|domain| domain.cpus().collect()).collect(),
                    cores,
                )
            }

            /// The CPUs sharing the highest-level Data or Unified cache under `cpu_dir`, or
            /// `None` when no such leaf exists or its list does not parse. The `cache/index*`
            /// leaf of the last-level cache varies by architecture, so every leaf is inspected. A
            /// malformed last-level list leaves the CPU without a domain rather than falling back
            /// to a lower level.
            fn llc(cpu_dir: &std::path::Path) -> Option<CpuSet> {
                let mut leaves: Vec<_> = std::fs::read_dir(cpu_dir.join("cache"))
                    .ok()?
                    .flatten()
                    .filter(|entry| entry.file_name().to_string_lossy().starts_with("index"))
                    .map(|entry| entry.path())
                    .collect();
                leaves.sort();
                let read = |leaf: &std::path::Path, name: &str| {
                    std::fs::read_to_string(leaf.join(name)).ok()
                };
                let mut best: Option<(u32, std::path::PathBuf)> = None;
                for leaf in leaves {
                    let Some(kind) = read(&leaf, "type") else {
                        continue;
                    };
                    if !matches!(kind.trim(), "Data" | "Unified") {
                        continue;
                    }
                    let Some(level) =
                        read(&leaf, "level").and_then(|level| level.trim().parse().ok())
                    else {
                        continue;
                    };
                    if best.as_ref().is_none_or(|(best, _)| level > *best) {
                        best = Some((level, leaf));
                    }
                }
                let (_, leaf) = best?;
                CpuSet::parse(&read(&leaf, "shared_cpu_list")?)
            }

            /// Reads the topology from the sysfs CPU directory `root`, normally
            /// `/sys/devices/system/cpu`. Entries other than `cpu` followed by digits are
            /// ignored. Returns `None` when the directory is unreadable or
            /// [`Self::from_entries`] rejects what it holds.
            fn from_sysfs(root: &std::path::Path) -> Option<Self> {
                let mut entries = Vec::new();
                for entry in std::fs::read_dir(root).ok()?.flatten() {
                    let name = entry.file_name();
                    let Some(id) = name.to_str().and_then(|name| name.strip_prefix("cpu")) else {
                        continue;
                    };
                    if id.is_empty() || !id.bytes().all(|byte| byte.is_ascii_digit()) {
                        continue;
                    }

                    // A CPU past what a mask can hold rejects the whole topology.
                    let cpu = id.parse::<usize>().unwrap_or(usize::MAX);
                    let path = entry.path();
                    let siblings =
                        std::fs::read_to_string(path.join("topology/thread_siblings_list"))
                            .ok()
                            .and_then(|list| CpuSet::parse(&list));
                    entries.push((cpu, Self::llc(&path), siblings));
                }
                Self::from_entries(&entries)
            }

            /// Builds a topology from `(cpu, label)` pairs, with one domain per distinct label
            /// in order of first appearance and every CPU a core of its own.
            #[cfg(test)]
            fn from_lists(lists: &[(usize, String)]) -> Option<Self> {
                let mut labels: Vec<&str> = Vec::new();
                let mut domains: Vec<Vec<usize>> = Vec::new();
                for (cpu, label) in lists {
                    let index = labels.iter().position(|&l| l == label).unwrap_or_else(|| {
                        labels.push(label);
                        domains.push(Vec::new());
                        labels.len() - 1
                    });
                    domains[index].push(*cpu);
                }
                let max_cpu = lists.iter().map(|(cpu, _)| *cpu).max()?;
                Self::new(domains, (0..=max_cpu).collect())
            }

            /// Gives the CPUs of each listed group of SMT siblings the lowest of them as their
            /// core.
            #[cfg(test)]
            fn with_siblings(mut self, groups: &[&[usize]]) -> Self {
                let max_cpu = groups.iter().flat_map(|group| group.iter()).copied().max();
                if let Some(max_cpu) = max_cpu
                    && max_cpu >= self.cores.len()
                {
                    let mut cores = self.cores.into_vec();
                    cores.extend(cores.len()..=max_cpu);
                    self.cores = cores.into_boxed_slice();
                }
                for group in groups {
                    let core = group.iter().copied().min().unwrap();
                    for &cpu in *group {
                        self.cores[cpu] = core;
                    }
                }
                self
            }

            /// Each domain, in domain order.
            #[commonware_macros::stability(ALPHA)]
            pub(crate) fn domains(&self) -> &[Domain] {
                &self.domains
            }

            /// The core of `cpu`, as the lowest CPU among its SMT siblings.
            pub(crate) fn core_of(&self, cpu: usize) -> usize {
                self.cores.get(cpu).copied().unwrap_or(cpu)
            }

            /// The number of distinct cores among the CPUs of `mask`.
            fn cores_in(&self, mask: &CpuSet) -> usize {
                let mut cores = CpuSet::empty();
                for cpu in mask.cpus() {
                    cores.set(self.core_of(cpu));
                }
                cores.cpus().count()
            }

            /// The number of domains in which `allowed` has at least two cores. Below two, a
            /// planned pool has nowhere to move work and keeps one unhomed group.
            #[commonware_macros::stability(ALPHA)]
            fn effective_domains(&self, allowed: &CpuSet) -> usize {
                self.domains
                    .iter()
                    .filter(|domain| self.cores_in(&domain.within(allowed).0) >= 2)
                    .count()
            }

            /// The home of a planned group of workers allowed on `cpus`: the domain holding every
            /// requested CPU, if one does, and the requested mask (see [`planned_mask`]).
            #[commonware_macros::stability(ALPHA)]
            fn plan_home(&self, allowed: &CpuSet, cpus: &[usize]) -> PlannedHome {
                let Some(mask) = planned_mask(allowed, cpus) else {
                    return (None, None);
                };
                let mut domains = mask.cpus().map(|cpu| self.domain_of(cpu));
                let first = domains.next().flatten();
                let domain = first.filter(|_| domains.all(|domain| domain == first));
                (domain, Some(mask))
            }
        }

        std::thread_local! {
            /// The affinity mask a worker started with. Later requests stay within this mask so
            /// homing respects inherited CPU restrictions.
            static INHERITED: std::cell::Cell<Option<CpuSet>> = const { std::cell::Cell::new(None) };
        }

        /// Records the calling worker's starting mask for later homing.
        fn remember_inherited_mask() {
            INHERITED.with(|cell| cell.set(thread_affinity()));
        }

        /// Applies `requested` within the worker's original mask. A missing request, fewer than
        /// `minimum` cores of `topology`, or a failed write gets one attempt to restore the
        /// original mask.
        fn apply_mask(topology: &Topology, requested: Option<CpuSet>, minimum: usize) {
            let Some(inherited) = INHERITED.with(|cell| cell.get()) else {
                return;
            };
            if let Some(requested) = requested {
                let effective = requested.intersection(&inherited);
                if topology.cores_in(&effective) >= minimum && set_thread_affinity(&effective) {
                    return;
                }
            }
            set_thread_affinity(&inherited);
        }

        /// The mask a planned group's workers request: those of `cpus` that `allowed` holds,
        /// ignoring any a mask cannot hold, or `None` when there are none.
        #[commonware_macros::stability(ALPHA)]
        fn planned_mask(allowed: &CpuSet, cpus: &[usize]) -> Option<CpuSet> {
            let mut mask = CpuSet::empty();
            for &cpu in cpus {
                if allowed.contains(cpu) {
                    mask.set(cpu);
                }
            }
            (!mask.is_empty()).then_some(mask)
        }

        /// Requests the calling thread's original mask, as read before the nudge, when dropped.
        pub(crate) struct Restore(CpuSet);

        impl Drop for Restore {
            fn drop(&mut self) {
                set_thread_affinity(&self.0);
            }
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

    /// A pause tests insert into the calling thread's next planned root between choosing a group
    /// in its domain and admitting the root there, so another root can fill that group first.
    static ADMISSION_PAUSE: std::cell::Cell<Option<Box<dyn FnOnce()>>> =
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

    /// The requested home domain. It is set at most once, at build or by the first homing, and
    /// read without the state lock.
    home: OnceLock<u16>,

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
            home: OnceLock::new(),
            state: Mutex::new(State {
                last_used: 0,
                submitters: Vec::new(),
                admitted_roots: 0,
            }),
        }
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

/// The groups a strategy splits the workers of its pool into.
pub(crate) struct Groups {
    /// The strategy's pool.
    pool: ThreadPool,

    /// All of the pool's workers, partitioned into groups in pool order.
    groups: Box<[Group]>,

    /// Claim counter that orders the groups' `last_used` ticks. It starts at 1, so a
    /// claimed group is more recent than a group never claimed.
    ticks: AtomicU64,

    /// Serializes first-home creation and mask requests so a domain has at most one home.
    homing: Mutex<()>,

    /// The topology for homing and the building thread's mask that sized the groups and bounds
    /// their CPU reservations. `None` when either is unknown, the pool has one worker, no domain
    /// allows two cores, or the mask allows two cores in only one domain.
    #[cfg(target_os = "linux")]
    affinity: Option<(&'static Topology, CpuSet)>,

    /// Whether the groups come from an explicit plan. Planned groups have fixed homes or none,
    /// never take a home on demand, and a root stays in its submitter's home group while that
    /// group can admit it. A single planned group tracks no claims. No group can take a home
    /// later, so a claim need not count against the other groups to keep them from being homed.
    planned: bool,

    /// Whether a call from outside every pool may be moved to its group's home domain.
    #[cfg(target_os = "linux")]
    allow_nudge: bool,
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

    /// Extends this claim to every group while retaining its root admission, if any. Planned
    /// groups never take a home after build, so their claims stay on their own group.
    pub(crate) fn into_wide(mut self) -> Self {
        if let Self::Tracked {
            groups,
            submitter,
            index,
            wide,
            ..
        } = &mut self
            && !*wide
            && !groups.planned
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
            homing: Mutex::new(()),
            #[cfg(target_os = "linux")]
            affinity: None,
            planned: false,
            #[cfg(target_os = "linux")]
            allow_nudge: true,
        }
    }

    /// Builds the pool `builder` describes and splits its workers into groups sized from the widest
    /// domain. A pool filling equal-sized allowed domains gets homes at startup, and otherwise each
    /// full-width group can take one home on demand.
    ///
    /// A pool of one worker, a host with fewer than two domains, a thread allowed fewer than two
    /// cores in every domain, and platforms without affinity control get one unhomed group of all
    /// the workers, which tracks no claims and writes no mask.
    pub(crate) fn build(
        builder: crate::rayon::ThreadPoolBuilder,
    ) -> Result<Self, crate::rayon::ThreadPoolBuildError> {
        #[cfg(target_os = "linux")]
        let topology = topology();
        #[cfg(not(target_os = "linux"))]
        let topology = None;
        Self::build_in(topology, builder)
    }

    /// The worker count for a full group. Returns `None` when every domain has fewer than two
    /// cores in `allowed`.
    ///
    /// The width follows the most cores `allowed` in any one domain, minus one worker at or above
    /// [`SLACK_FROM`] cores.
    #[cfg(target_os = "linux")]
    fn group_width(topology: &Topology, allowed: &CpuSet) -> Option<usize> {
        let widest = topology
            .domains
            .iter()
            .map(|domain| topology.cores_in(&domain.within(allowed).0))
            .max()?;
        let width = if widest >= SLACK_FROM {
            widest - 1
        } else {
            widest
        };
        (width > 1).then_some(width)
    }

    /// [`Self::build`] for an explicit topology, or none.
    fn build_in(
        #[cfg(target_os = "linux")] topology: Option<&'static Topology>,
        #[cfg(not(target_os = "linux"))] topology: Option<()>,
        mut builder: crate::rayon::ThreadPoolBuilder,
    ) -> Result<Self, crate::rayon::ThreadPoolBuildError> {
        // The registry caps the worker count the same way, so the groups cover every worker.
        let parallelism = builder
            .get_num_threads()
            .clamp(1, crate::rayon::THREADS_MAX);

        // An exact partition fixes the group width and homes, and otherwise the widest allowed
        // domain sizes the groups. Homing stays disabled when neither applies, when the pool has
        // one worker, and on a host with one domain, which leaves nowhere to move work.
        #[cfg(target_os = "linux")]
        let affinity = topology
            .filter(|topology| parallelism >= 2 && topology.domains.len() >= 2)
            .and_then(|topology| Some((topology, thread_affinity()?)));
        #[cfg(target_os = "linux")]
        let partition = affinity
            .as_ref()
            .and_then(|(topology, allowed)| topology.partition(allowed, parallelism));
        #[cfg(target_os = "linux")]
        let width = partition
            .as_ref()
            .map(|partition| partition.width)
            .or_else(|| {
                affinity
                    .as_ref()
                    .and_then(|(topology, allowed)| Self::group_width(topology, allowed))
            });
        #[cfg(target_os = "linux")]
        let (affinity, width) = (
            affinity.filter(|_| width.is_some()),
            width.unwrap_or(parallelism),
        );
        #[cfg(not(target_os = "linux"))]
        let width = {
            let _ = topology;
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
            // Every worker records its inherited mask, and workers with fixed homes request their
            // domain masks before running any job. The builder's own start handler runs first.
            let masks: Option<Box<[CpuSet]>> = partition
                .as_ref()
                .map(|partition| partition.homes.iter().map(|&(_, mask)| mask).collect());
            let start_handler = builder.take_start_handler();
            builder = builder.start_handler(move |worker| {
                if let Some(start_handler) = &start_handler {
                    start_handler(worker);
                }
                remember_inherited_mask();
                if let Some(masks) = &masks {
                    apply_mask(topology, Some(masks[worker.group]), 2);
                }
            });
        }
        let groups = Self::new(Arc::new(builder.build()?));

        // Fixed homes are recorded before any call can look for a home.
        #[cfg(target_os = "linux")]
        let groups = {
            if let Some(partition) = &partition {
                for (group, &(home, _)) in groups.groups.iter().zip(partition.homes.iter()) {
                    assert!(group.home.set(home).is_ok(), "a group must be homed once");
                }
            }
            Self { affinity, ..groups }
        };
        Ok(groups)
    }

    /// Builds the pool `builder` describes with the groups of `plan`: one group per home, in
    /// worker order, as wide as the home asks, with its workers requesting the home's CPUs within
    /// the building thread's mask before running any job. A group takes the home's domain when
    /// those CPUs lie in one domain, and has no home otherwise. Homes never move and no group
    /// takes one on demand.
    ///
    /// The pool is one unhomed group that tracks no claims and writes no mask when the widths do
    /// not sum to the builder's worker count, on platforms without affinity control, and, unless
    /// the plan forces its masks, when the topology is unknown or the building thread's CPUs fall
    /// in one effective domain. A plan that forces its masks keeps its groups and masks there, but
    /// no group gets a home domain.
    #[commonware_macros::stability(ALPHA)]
    pub(crate) fn build_planned(
        builder: crate::rayon::ThreadPoolBuilder,
        plan: &crate::placement::Plan,
    ) -> Result<Self, crate::rayon::ThreadPoolBuildError> {
        #[cfg(target_os = "linux")]
        let topology = topology();
        #[cfg(not(target_os = "linux"))]
        let topology = None;
        Self::build_planned_in(topology, builder, plan)
    }

    /// [`Self::build_planned`] for an explicit topology, or none.
    #[commonware_macros::stability(ALPHA)]
    fn build_planned_in(
        #[cfg(target_os = "linux")] topology: Option<&'static Topology>,
        #[cfg(not(target_os = "linux"))] topology: Option<()>,
        mut builder: crate::rayon::ThreadPoolBuilder,
        plan: &crate::placement::Plan,
    ) -> Result<Self, crate::rayon::ThreadPoolBuildError> {
        // A taken-over thread keeps its own mask, which the plan cannot own.
        if builder.uses_current_thread() && plan.homes().iter().any(|home| !home.cpus().is_empty())
        {
            return Err(crate::rayon::ThreadPoolBuildError::planned_current_thread());
        }
        let parallelism = builder
            .get_num_threads()
            .clamp(1, crate::rayon::THREADS_MAX);
        let fits = plan.parallelism() == parallelism;

        // Homes need a topology, the building thread's mask, and two effective domains in it.
        // Forced masks need only the mask. Miri makes no affinity syscall, and has no topology.
        #[cfg(target_os = "linux")]
        let (affinity, homes) = {
            let domains = topology
                .filter(|_| fits)
                .and_then(|topology| Some((topology, thread_affinity()?)))
                .filter(|(topology, allowed)| topology.effective_domains(allowed) >= 2);
            match domains {
                Some((topology, allowed)) => {
                    let homes: Box<[PlannedHome]> = plan
                        .homes()
                        .iter()
                        .map(|home| topology.plan_home(&allowed, home.cpus()))
                        .collect();
                    (Some((topology, allowed)), Some(homes))
                }
                None if fits && plan.forced_masks() && !cfg!(miri) => {
                    let homes = thread_affinity().map(|allowed| -> Box<[PlannedHome]> {
                        plan.homes()
                            .iter()
                            .map(|home| (None, planned_mask(&allowed, home.cpus())))
                            .collect()
                    });
                    (None, homes)
                }
                None => (None, None),
            }
        };
        #[cfg(not(target_os = "linux"))]
        let homes: Option<()> = {
            let _ = (topology, fits);
            None
        };
        let widths: Box<[usize]> = if homes.is_some() {
            plan.homes().iter().map(|home| home.width().get()).collect()
        } else {
            Box::new([parallelism])
        };
        builder = builder.group_widths(widths.clone());
        if !builder.has_thread_name() {
            builder =
                builder.thread_name(|worker| format!("group{}-{}", worker.group, worker.offset));
        }
        #[cfg(target_os = "linux")]
        if let Some(homes) = &homes {
            // Workers request their masks before running any job, after the builder's own start
            // handler. A worker whose mask holds its whole inherited mask writes nothing, and one
            // the kernel refuses keeps its inherited mask.
            let masks: Box<[Option<CpuSet>]> = homes.iter().map(|&(_, mask)| mask).collect();
            let start_handler = builder.take_start_handler();
            builder = builder.start_handler(move |worker| {
                if let Some(start_handler) = &start_handler {
                    start_handler(worker);
                }
                let Some(mask) = masks[worker.group] else {
                    return;
                };
                remember_inherited_mask();
                if let Some(inherited) = INHERITED.with(std::cell::Cell::get) {
                    let effective = mask.intersection(&inherited);
                    if !effective.is_empty()
                        && effective != inherited
                        && !set_thread_affinity(&effective)
                    {
                        set_thread_affinity(&inherited);
                    }
                }
            });
        }
        let pool = builder.build()?;
        let groups = widths
            .iter()
            .map(|&width| Group::new(width, width))
            .collect();

        // No planned group takes a home after build, homed or not.
        let groups = Self {
            groups,
            planned: true,
            #[cfg(target_os = "linux")]
            allow_nudge: plan.allow_nudge(),
            ..Self::new(Arc::new(pool))
        };
        #[cfg(target_os = "linux")]
        let groups = {
            if let Some(homes) = &homes {
                for (group, &(home, _)) in groups.groups.iter().zip(homes.iter()) {
                    if let Some(home) = home {
                        assert!(group.home.set(home).is_ok(), "a group must be homed once");
                    }
                }
            }
            Self { affinity, ..groups }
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
            self.affinity.as_ref()?.0.current_domain()
        }
        #[cfg(not(target_os = "linux"))]
        {
            None
        }
    }

    /// Claims a group for a Local call from the calling thread. The call takes the group homed in
    /// the thread's domain that can take Local work, the least loaded of a plan's several, or homes
    /// the first idle, unhomed group that can take Local work. A new home requires enough allowed
    /// cores for every worker in the group. Returns `None` when the thread's domain is unknown or
    /// no group can serve it.
    pub(crate) fn local(self: &Arc<Self>) -> Option<Lease> {
        // A single planned group is the only choice, and its claims are not tracked.
        if self.planned && self.groups.len() == 1 {
            return Some(Lease::Untracked);
        }
        let domain = self.current_domain()?;
        self.local_in(domain)
    }

    /// [`Self::local`] for a caller in `domain`.
    fn local_in(self: &Arc<Self>, domain: u16) -> Option<Lease> {
        let submitter = std::thread::current().id();

        // A home never changes once set, so the scans read homes without a lock and only a claim
        // locks its group's state. Only a plan can home several groups in one domain, so only a
        // plan compares their loads.
        let claim_home = || {
            let mut homed = self
                .groups
                .iter()
                .enumerate()
                .filter(|(_, group)| group.placeable() && group.home.get() == Some(&domain));
            let first = homed.next()?;
            let (index, group) = if self.planned {
                std::iter::once(first)
                    .chain(homed)
                    .min_by_key(|(_, group)| group.state.lock().in_flight())?
            } else {
                first
            };
            let tick = self.ticks.fetch_add(1, Ordering::Relaxed);
            group.state.lock().claim(tick, submitter);
            Some(Lease::tracked(self, submitter, index, false))
        };
        if let Some(lease) = claim_home() {
            return Some(lease);
        }

        // Planned homes are fixed at build.
        if self.planned {
            return None;
        }
        #[cfg(test)]
        if let Some(pause) = HOMING_SCAN_PAUSE.take() {
            pause();
        }

        // The pool's mask never changes, so a domain without room for a full group is turned away
        // without the lock.
        #[cfg(target_os = "linux")]
        if let Some((topology, allowed)) = &self.affinity {
            let (mask, _) = topology.domains[usize::from(domain)].within(allowed);
            if topology.cores_in(&mask) < self.groups[0].width {
                return None;
            }
        }

        // Homes are set once and only on placeable groups. Once every placeable group is seen
        // homed, no home can appear later, so a second lookup is final.
        if !self
            .groups
            .iter()
            .any(|group| group.placeable() && group.home.get().is_none())
        {
            return claim_home();
        }

        // A concurrent creator may assign this domain before the lock is acquired.
        let _homing = self.homing.lock();
        if let Some(lease) = claim_home() {
            return Some(lease);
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
            if group.home.get().is_some() || !state.submitters.is_empty() {
                continue;
            }
            assert!(group.home.set(domain).is_ok(), "a group must be homed once");
            state.claim(tick, submitter);
            let lease = Lease::tracked(self, submitter, index, false);
            drop(state);
            self.home(index);
            return Some(lease);
        }
        None
    }

    /// Queues mask requests for the newly homed `group` and for floating workers. The caller must
    /// hold the homing lock. Workers apply requests in order after their own deques drain, so they
    /// may apply them at different times, and the operating system may reject one.
    #[allow(
        clippy::missing_const_for_fn,
        reason = "const only where no topology exists"
    )]
    fn home(&self, group: usize) {
        #[cfg(target_os = "linux")]
        if let Some((topology, allowed)) = self.affinity {
            let (homes, floating) = topology.reservations(
                &allowed,
                self.groups
                    .iter()
                    .map(|group| (group.width, group.home.get().copied())),
            );
            let requests: Vec<Option<(Option<CpuSet>, usize)>> = homes
                .into_iter()
                .enumerate()
                .map(|(index, home)| {
                    (index == group || home.is_none())
                        .then_some(home.map_or((floating, 1), |home| (Some(home), 2)))
                })
                .collect();
            let width = self.groups[0].width;
            self.pool.spawn_broadcast(move |context| {
                if let Some((requested, minimum)) = requests[context.index() / width] {
                    apply_mask(topology, requested, minimum);
                }
            });
        }
        let _ = group;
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
                .position(|group| group.home.get() == Some(&domain))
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
    /// the claiming thread's domain is known, except on a single planned group. `domain` is only
    /// called when there is one group.
    fn must_track(&self, domain: impl FnOnce() -> Option<u16>) -> bool {
        self.groups.len() > 1 || (!self.planned && domain().is_some())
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
        if !self.allow_nudge || crate::rayon::current_thread_index().is_some() {
            return None;
        }
        let (topology, _) = self.affinity.as_ref()?;
        let home = *self.groups[group].home.get()?;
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
        if self.planned {
            if self.groups.len() == 1 {
                return (Lease::Untracked, true);
            }
            return self.planned_root();
        }
        let mut lease = self
            .current_domain()
            .and_then(|domain| {
                let home = self
                    .groups
                    .iter()
                    .position(|group| group.home.get() == Some(&domain));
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

    /// [`Self::root`] for planned groups. Of the groups homed in the submitter's domain that can
    /// take Local work and have admitted fewer roots than they have workers, the least loaded one
    /// claims and admits the root, whatever else runs there. Otherwise the least loaded group with
    /// room elsewhere does, ties going to groups homed in the submitter's domain. When no group
    /// has room, the least loaded group takes the root without admission, so it runs Wide.
    fn planned_root(self: &Arc<Self>) -> (Lease, bool) {
        let submitter = std::thread::current().id();
        let domain = self.current_domain();
        let room =
            |group: &Group, state: &State| group.placeable() && state.admitted_roots < group.width;
        let admit = |index: usize| {
            let group = &self.groups[index];
            let mut state = group.state.lock();
            if !room(group, &state) {
                return None;
            }
            let tick = self.ticks.fetch_add(1, Ordering::Relaxed);
            state.claim(tick, submitter);
            state.admitted_roots += 1;
            drop(state);
            Some(Lease::Tracked {
                groups: Arc::clone(self),
                submitter,
                index,
                wide: false,
                admitted: true,
            })
        };

        // Homes never change, so only the groups homed in the submitter's domain are locked. A
        // lone such group is tried without a scan. A concurrent root can fill the chosen group
        // first, and the scan then runs again, checking every group's room, so the root stays in
        // its domain while any group there has room.
        let home = |group: &Group| domain.is_some() && group.home.get() == domain.as_ref();
        let mut scanned = false;
        loop {
            let mut homed = (0..self.groups.len())
                .filter(|&index| self.groups[index].placeable() && home(&self.groups[index]));
            let chosen = match (homed.next(), homed.next()) {
                (Some(only), None) if !scanned => Some(only),
                (Some(first), second) => std::iter::once(first)
                    .chain(second)
                    .chain(homed)
                    .filter_map(|index| {
                        let group = &self.groups[index];
                        let state = group.state.lock();
                        room(group, &state).then(|| (state.in_flight(), index))
                    })
                    .min()
                    .map(|(_, index)| index),
                (None, _) => None,
            };
            let Some(index) = chosen else {
                break;
            };
            #[cfg(test)]
            if let Some(pause) = ADMISSION_PAUSE.take() {
                pause();
            }
            if let Some(lease) = admit(index) {
                return (lease, true);
            }
            scanned = true;
        }

        // The scan reads each group under its own lock, so a concurrent root can fill the chosen
        // group first, and the scan then runs again. Each retry follows another root's admission,
        // so the roots as a whole make progress.
        loop {
            let (full, index) = (0..self.groups.len())
                .map(|index| {
                    let group = &self.groups[index];
                    let state = group.state.lock();
                    let key = (
                        !room(group, &state),
                        state.in_flight(),
                        !home(group),
                        state.last_used,
                    );
                    (key, index)
                })
                .min()
                .map(|((full, ..), index)| (full, index))
                .expect("a strategy must have at least one group");
            if full {
                return (self.lease(index), false);
            }
            if let Some(lease) = admit(index) {
                return (lease, true);
            }
        }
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
                    group.home.get().copied(),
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
    use crate::rayon::ThreadPoolBuilder;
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
        let homing = groups.affinity.is_some();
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
        assert_eq!(leased(&groups, &lease).home.get().copied(), Some(1));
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
        assert_eq!(leased(&groups, &b).home.get().copied(), Some(1));
        drop((fallback, b));
        assert!(groups.local().is_none());
        for (group, home) in groups.groups().iter().zip([0, 1]) {
            assert_eq!(group.home.get(), Some(&home));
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
            group.home.set(home).unwrap();
        }

        // A domain without a group gets no home, and its job leaves the homes in place.
        Groups::fake_domain(Some(2));
        assert!(groups.local().is_none());
        let (lease, admitted) = groups.root();
        assert!(admitted);
        drop(lease);
        for (group, home) in groups.groups().iter().zip([0, 1]) {
            assert_eq!(group.home.get().copied(), Some(home));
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
        assert_eq!(groups.groups()[1].home.get().copied(), None);
        assert_eq!(groups.groups()[1].state.lock().in_flight(), 1);

        // Once the Wide call finishes, domain 1 homes group 1.
        drop(work);
        let lease = groups.local().unwrap();
        assert_eq!(lease.group(), 1);
        assert_eq!(groups.groups()[0].home.get().copied(), Some(0));
        assert_eq!(leased(&groups, &lease).home.get().copied(), Some(1));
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
            .filter(|group| group.home.get() == Some(&0))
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
        assert_eq!(leased(&groups, &job).home.get().copied(), Some(1));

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
            assert_eq!(groups.groups()[1].home.get().copied(), None);
        }
    }

    /// Planned groups of `widths` workers, group `g` homed in fake domain `homes[g]`.
    fn planned_in(widths: &[usize], homes: &[u16]) -> Arc<Groups> {
        let pool = ThreadPoolBuilder::new(NZUsize!(widths.iter().sum()))
            .group_widths(widths.to_vec())
            .build()
            .unwrap();
        assert_eq!(pool.group_widths(), widths);
        let groups = Groups {
            groups: widths
                .iter()
                .map(|&width| Group::new(width, width))
                .collect(),
            planned: true,
            ..Groups::new(Arc::new(pool))
        };
        for (&home, group) in homes.iter().zip(groups.groups.iter()) {
            group.home.set(home).unwrap();
        }
        Arc::new(groups)
    }

    /// Planned groups of `widths` workers, group `g` homed in fake domain `g`.
    fn planned(widths: &[usize]) -> Arc<Groups> {
        let homes: Vec<u16> = (0..widths.len())
            .map(|home| u16::try_from(home).unwrap())
            .collect();
        planned_in(widths, &homes)
    }

    /// A planned root stays in its submitter's home group while that group admits fewer roots
    /// than it has workers, even when another thread's roots, widened over every group, are in
    /// flight there. A full home sends the root to the least loaded group, and a tie in load goes
    /// to the home group.
    #[test]
    fn planned_root_keeps_home_while_it_has_capacity() {
        let groups = planned(&[2, 2]);

        // Another thread in domain 1 holds a widened root. With fixed homes, widening keeps the
        // claim on its own group.
        let other = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    Groups::fake_domain(Some(1));
                    let (root, admitted) = groups.root();
                    Groups::fake_domain(None);
                    assert!(admitted);
                    assert_eq!(root.group(), 1);
                    root.into_wide()
                })
                .join()
                .unwrap()
        });
        assert!(groups.groups[1].busy_with_others());
        assert!(!groups.groups[0].has_leases());

        // This thread's roots from domain 1 stay home while group 1 has room. Unplanned groups
        // would have moved the first one away.
        Groups::fake_domain(Some(1));
        let (second, admitted) = groups.root();
        assert!(admitted);
        assert_eq!(second.group(), 1);

        // Group 1 has admitted two roots for its two workers, so the next root takes the less
        // loaded group 0.
        let (third, admitted) = groups.root();
        assert!(admitted);
        assert_eq!(third.group(), 0);

        // Group 0 has admitted one root, so another root from domain 0 stays home.
        Groups::fake_domain(Some(0));
        let (fourth, admitted) = groups.root();
        assert!(admitted);
        assert_eq!(fourth.group(), 0);
        drop((other, second, third, fourth));
        for group in &groups.groups {
            let state = group.state.lock();
            assert_eq!(state.admitted_roots, 0);
            assert_eq!(state.in_flight(), 0);
        }
        Groups::fake_domain(None);
    }

    /// When every group is full and carries the same load, a planned root keeps the home group's
    /// wakeup preference, as an overflow without admission.
    #[test]
    fn planned_root_ties_go_home() {
        let groups = planned(&[2, 2]);
        let mut roots = Vec::new();
        for domain in [0, 0, 1, 1] {
            Groups::fake_domain(Some(domain));
            let (root, admitted) = groups.root();
            assert!(admitted);
            assert_eq!(root.group(), usize::from(domain));
            roots.push(root);
        }

        // Both groups carry two claims and are full.
        Groups::fake_domain(Some(1));
        let (fifth, admitted) = groups.root();
        assert!(!admitted);
        assert_eq!(fifth.group(), 1);

        // Without a known domain, the less loaded group takes it.
        Groups::fake_domain(None);
        let (sixth, admitted) = groups.root();
        assert!(!admitted);
        assert_eq!(sixth.group(), 0);
        drop((roots, fifth, sixth));
    }

    /// A group too narrow for Local work admits no root, and a full home group sends the root to
    /// another group with room, or else unadmitted to the least loaded group.
    #[test]
    fn planned_root_skips_groups_too_narrow_for_local_work() {
        let groups = planned(&[2, 1, 2]);
        assert!(!groups.groups[1].placeable());
        Groups::fake_domain(Some(1));
        let (first, admitted) = groups.root();
        assert!(admitted);
        assert_eq!(first.group(), 0);
        Groups::fake_domain(Some(0));
        let roots: Vec<_> = (0..3).map(|_| groups.root()).collect();
        let placed: Vec<_> = roots
            .iter()
            .map(|(root, admitted)| (root.group(), *admitted))
            .collect();
        assert_eq!(placed, [(0, true), (2, true), (2, true)]);

        // With every group that takes Local work full, the least loaded group takes the root
        // unadmitted.
        let (fifth, admitted) = groups.root();
        assert!(!admitted);
        assert_eq!(fifth.group(), 1);
        drop((first, roots, fifth));
        Groups::fake_domain(None);
    }

    /// Several groups homed in one domain share its roots and Local work by load, and Local work
    /// from a domain whose only group is too narrow for it finds no home group.
    #[test]
    fn planned_groups_sharing_a_domain_split_its_work() {
        let groups = planned_in(&[2, 2, 2], &[0, 1, 0]);
        Groups::fake_domain(Some(0));
        let roots: Vec<_> = (0..5).map(|_| groups.root()).collect();
        let placed: Vec<_> = roots
            .iter()
            .map(|(root, admitted)| (root.group(), *admitted))
            .collect();
        assert_eq!(
            placed,
            [(0, true), (2, true), (0, true), (2, true), (1, true)]
        );
        drop(roots);
        let first = groups.local().unwrap();
        let second = groups.local().unwrap();
        assert_eq!((first.group(), second.group()), (0, 2));
        drop((first, second));

        let narrow = planned(&[1, 3]);
        Groups::fake_domain(Some(0));
        assert!(narrow.local().is_none());
        assert_eq!(narrow.least_loaded().group(), 1);
        Groups::fake_domain(None);
    }

    /// A root that loses the group it chose in its domain to a concurrent root takes another
    /// group with room in that domain before any group elsewhere.
    #[test]
    fn planned_root_rescans_its_domain_after_a_lost_admission() {
        let groups = planned_in(&[2, 2, 2], &[0, 1, 0]);
        Groups::fake_domain(Some(0));
        let first = groups.root();
        let second = groups.root();
        assert_eq!((first.0.group(), second.0.group()), (0, 2));

        // The next root chooses group 0, and another root fills it before the admission.
        let filler = std::rc::Rc::new(std::cell::RefCell::new(None));
        ADMISSION_PAUSE.set(Some(Box::new({
            let (groups, filler) = (groups.clone(), filler.clone());
            move || *filler.borrow_mut() = Some(groups.root())
        })));
        let (third, admitted) = groups.root();
        let (fourth, filled) = filler.borrow_mut().take().unwrap();
        assert_eq!((fourth.group(), filled), (0, true));
        assert_eq!((third.group(), admitted), (2, true));
        drop((first, second, third, fourth));
        Groups::fake_domain(None);
    }

    /// Planned groups never take a home on demand, and a single planned group tracks no claims.
    #[test]
    fn planned_groups_never_home_on_demand() {
        let groups = planned(&[2, 2]);

        // A domain without a planned group gets no Local group and its root is not homed.
        Groups::fake_domain(Some(5));
        assert!(groups.local().is_none());
        let (root, _) = groups.root();
        assert!(
            groups
                .groups
                .iter()
                .all(|group| group.home.get() != Some(&5))
        );
        drop(root);

        // One planned group: every claim is untracked, whatever the caller's domain.
        let single = planned(&[2]);
        Groups::fake_domain(Some(0));
        let claims = [
            single.local().unwrap(),
            single.wide(),
            single.lease(0),
            single.least_loaded(),
            single.root().0.into_wide(),
        ];
        assert!(claims.iter().all(|lease| matches!(lease, Lease::Untracked)));
        assert!(!single.groups[0].has_leases());
        Groups::fake_domain(None);
    }

    #[cfg(target_os = "linux")]
    mod linux {
        use super::*;
        use crate::{
            Strategy as _,
            placement::{Home, Plan},
        };

        /// A mask allowing exactly `cpus`.
        fn cpu_set(cpus: impl IntoIterator<Item = usize>) -> CpuSet {
            let mut mask = CpuSet::empty();
            for cpu in cpus {
                mask.set(cpu);
            }
            mask
        }

        /// A home reserves every allowed CPU of its domain, including those beyond its group's
        /// width, and floating workers get the rest.
        #[test]
        fn reservations_keep_spare_domain_cpus() {
            let lists: Vec<_> = (0..16).map(|cpu| (cpu, (cpu / 8).to_string())).collect();
            let topology = Topology::from_lists(&lists).unwrap();
            let (homes, floating) =
                topology.reservations(&cpu_set(0..16), [(7, Some(0)), (1, None)]);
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
            let (homes, floating) = topology.reservations(&cpu_set(0..64), groups);
            assert!(floating.is_none());
            for (home, mask) in homes[..8].iter().enumerate() {
                let mask = mask.unwrap();
                assert_eq!(mask.cpus().count(), 8);
                assert!(mask.cpus().all(|cpu| cpu / 8 == home));
            }
            assert!(homes[8..].iter().all(Option::is_none));
        }

        /// A home keeps the allowed CPUs of its domain even when they are fewer than its group's
        /// workers, and floating workers get no mask when fewer cores remain than there are
        /// floating workers.
        #[test]
        fn reservations_keep_restricted_home_masks() {
            let lists: Vec<_> = (0..12).map(|cpu| (cpu, (cpu >= 4).to_string())).collect();
            let topology = Topology::from_lists(&lists).unwrap();

            // A home narrower than its group keeps its domain's allowed CPUs, and floating workers
            // get the rest.
            let allowed = cpu_set([0, 2, 3, 5, 7, 9, 11]);
            let (homes, floating) = topology.reservations(&allowed, [(5, Some(0)), (2, None)]);
            assert_eq!(homes[0].unwrap().cpus().collect::<Vec<_>>(), vec![0, 2, 3]);
            assert_eq!(
                floating.unwrap().cpus().collect::<Vec<_>>(),
                vec![5, 7, 9, 11]
            );

            // Floating workers get no mask when the home reserves every allowed CPU.
            let (homes, floating) =
                topology.reservations(&cpu_set(0..4), [(3, Some(0)), (3, None)]);
            assert_eq!(homes[0].unwrap().cpus().count(), 4);
            assert!(floating.is_none());
        }

        /// Floating workers get a mask when exactly one core remains per floating worker, and none
        /// when one fewer remains.
        #[test]
        fn reservations_float_at_exact_capacity() {
            let lists: Vec<_> = (0..8).map(|cpu| (cpu, (cpu / 4).to_string())).collect();
            let topology = Topology::from_lists(&lists).unwrap();
            let allowed = cpu_set(0..8);
            let (_, floating) = topology.reservations(&allowed, [(3, Some(0)), (4, None)]);
            assert_eq!(
                floating.unwrap().cpus().collect::<Vec<_>>(),
                (4..8).collect::<Vec<_>>()
            );
            let (_, floating) = topology.reservations(&allowed, [(3, Some(0)), (5, None)]);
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
            .map(|allowed| Groups::group_width(&topology, &allowed));
            assert_eq!(widths, [Some(7), Some(5), Some(5), None]);
        }

        /// Two domains of four cores with two threads each: CPUs 0-7 and 8-15, where CPU `c` and
        /// `c + 4` share a core.
        fn smt_topology() -> Topology {
            let lists: Vec<_> = (0..16).map(|cpu| (cpu, (cpu / 8).to_string())).collect();
            let pairs: Vec<[usize; 2]> = (0..4).chain(8..12).map(|cpu| [cpu, cpu + 4]).collect();
            let groups: Vec<&[usize]> = pairs.iter().map(|pair| &pair[..]).collect();
            Topology::from_lists(&lists).unwrap().with_siblings(&groups)
        }

        /// Group widths and partitions count physical cores, so SMT siblings never double a
        /// group, while a home still holds every allowed thread of its domain.
        #[test]
        fn groups_count_physical_cores() {
            let topology = smt_topology();
            let all = cpu_set(0..16);
            assert_eq!(topology.cores_in(&all), 8);
            assert_eq!(topology.cores_in(&cpu_set([0, 4])), 1);
            assert_eq!(topology.cores_in(&cpu_set([0, 5])), 2);

            // Four cores per domain give groups of four, not seven.
            assert_eq!(Groups::group_width(&topology, &all), Some(4));

            // One worker per core partitions the pool into two fixed groups of four, each homed
            // on all eight threads of its domain. One worker per thread does not.
            let partition = topology.partition(&all, 8).unwrap();
            assert_eq!(partition.width, 4);
            for (home, mask) in partition.homes.iter() {
                assert_eq!(mask.cpus().count(), 8);
                assert!(
                    mask.cpus()
                        .all(|cpu| topology.domain_of(cpu) == Some(*home))
                );
            }
            assert!(topology.partition(&all, 16).is_none());
        }

        /// Floating workers get a mask only when the CPUs outside the homes hold a core for each
        /// of them, however many threads those cores run.
        #[test]
        fn reservations_count_floating_cores() {
            let topology = smt_topology();
            let all = cpu_set(0..16);

            // Homing group 0 leaves domain 1, whose four cores run eight threads.
            let (_, floating) = topology.reservations(&all, [(4, Some(0)), (4, None)]);
            assert_eq!(
                floating.unwrap().cpus().collect::<Vec<_>>(),
                (8..16).collect::<Vec<_>>()
            );

            // Five floating workers, in one group or as the [4, 4, 1] split of nine, would share
            // cores, so they keep their original masks.
            let crowded: [&[(usize, Option<u16>)]; 2] = [
                &[(4, Some(0)), (5, None)],
                &[(4, Some(0)), (4, None), (1, None)],
            ];
            for groups in crowded {
                let (_, floating) = topology.reservations(&all, groups.iter().copied());
                assert!(floating.is_none());
            }
        }

        /// A CPU list parses to its CPUs, and an empty, malformed, reversed, or oversized list
        /// does not parse.
        #[test]
        fn cpu_set_parses_lists() {
            let set = CpuSet::parse("0-2,5,7-8\n").unwrap();
            assert_eq!(set.cpus().collect::<Vec<_>>(), [0, 1, 2, 5, 7, 8]);
            assert!(set == cpu_set([0, 1, 2, 5, 7, 8]));
            assert!(set != cpu_set([0, 1, 2, 5, 7]));
            assert!(!set.contains(CPU_SETSIZE));
            let last = CpuSet::parse(&(CPU_SETSIZE - 1).to_string()).unwrap();
            assert_eq!(last.cpus().collect::<Vec<_>>(), [CPU_SETSIZE - 1]);
            let oversized = [CPU_SETSIZE.to_string(), format!("0-{CPU_SETSIZE}")];
            for list in ["", "\n", "x", "1-", "3-1", "1,,2", "1, 2"]
                .into_iter()
                .chain(oversized.iter().map(String::as_str))
            {
                assert!(CpuSet::parse(list).is_none(), "{list:?} must not parse");
            }
        }

        /// Entries for CPUs 0 to 7, listed out of order, with each CPU's last-level cache and SMT
        /// sibling lists indexed by CPU.
        fn entries(
            llc: [&str; 8],
            siblings: [&str; 8],
        ) -> Vec<(usize, Option<CpuSet>, Option<CpuSet>)> {
            [6, 7, 4, 5, 0, 1, 2, 3]
                .into_iter()
                .map(|cpu| (cpu, CpuSet::parse(llc[cpu]), CpuSet::parse(siblings[cpu])))
                .collect()
        }

        /// A domain is a cache list every CPU it names agrees on, and a core is a sibling list
        /// every CPU it names agrees on within one domain. Domains come in order of lowest CPU.
        #[test]
        fn entries_need_agreement() {
            const LLC: [&str; 8] = ["0-3", "0-3", "0-3", "0-3", "4-7", "4-7", "4-7", "4-7"];

            // CPUs 0 and 1 share a core. CPUs 2 and 6 agree on a core across domains, CPU 5 claims
            // a core with CPU 4, which lists itself alone, CPU 3's list is malformed, and CPU 7's
            // names a CPU without an entry, so each of those is a core of its own.
            let siblings = ["0-1", "0-1", "2,6", "x", "4", "4-5", "2,6", "7-8"];
            let topology = Topology::from_entries(&entries(LLC, siblings)).unwrap();
            assert_eq!(
                topology
                    .domains
                    .iter()
                    .map(|domain| domain.cpus.to_vec())
                    .collect::<Vec<_>>(),
                [vec![0, 1, 2, 3], vec![4, 5, 6, 7]]
            );
            let cores: Vec<usize> = (0..8).map(|cpu| topology.core_of(cpu)).collect();
            assert_eq!(cores, [0, 0, 2, 3, 4, 5, 6, 7]);
            assert_eq!(topology.cores_in(&cpu_set(0..8)), 7);

            // A list its CPUs disagree on is no domain, and siblings outside every domain share
            // no core.
            let llc = ["0-3", "0-3", "2-3", "2-3", "4-7", "4-7", "4-7", "4-5"];
            let siblings = ["0-1", "0-1", "2-3", "2-3", "4-5", "4-5", "6", "7"];
            let topology = Topology::from_entries(&entries(llc, siblings)).unwrap();
            assert_eq!(topology.domains.len(), 1);
            assert_eq!(topology.domains[0].cpus.to_vec(), [2, 3]);
            assert_eq!(topology.domain_of(0), None);
            let cores: Vec<usize> = (0..8).map(|cpu| topology.core_of(cpu)).collect();
            assert_eq!(cores, [0, 1, 2, 2, 4, 5, 6, 7]);

            // No entries, no agreed domain, or a CPU past what a mask holds leave no topology.
            assert!(Topology::from_entries(&[]).is_none());
            assert!(Topology::from_entries(&entries(["x"; 8], ["x"; 8])).is_none());
            let mut oversized = entries(LLC, ["x"; 8]);
            oversized.push((CPU_SETSIZE, None, None));
            assert!(Topology::from_entries(&oversized).is_none());
        }

        /// A sysfs CPU directory in a temporary directory, removed on drop.
        struct Sysfs(std::path::PathBuf);

        impl Sysfs {
            /// An empty directory.
            fn new() -> Self {
                static NEXT: AtomicU64 = AtomicU64::new(0);
                let root = std::env::temp_dir().join(format!(
                    "commonware_parallel_sysfs_{}_{}",
                    std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed)
                ));
                std::fs::create_dir_all(&root).unwrap();
                Self(root)
            }

            /// Writes `contents` to `path` under the root.
            fn write(&self, path: &str, contents: &str) {
                let path = self.0.join(path);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, contents).unwrap();
            }

            /// Adds cache leaf `index` of `cpu`.
            fn leaf(&self, cpu: usize, index: usize, kind: &str, level: u32, list: &str) {
                let leaf = format!("cpu{cpu}/cache/index{index}");
                self.write(&format!("{leaf}/type"), kind);
                self.write(&format!("{leaf}/level"), &level.to_string());
                self.write(&format!("{leaf}/shared_cpu_list"), list);
            }

            /// Adds `cpu` with private L1 and L2 caches, the last-level `llc` list, and the
            /// SMT `siblings` list.
            fn cpu(&self, cpu: usize, llc: &str, siblings: &str) {
                self.leaf(cpu, 0, "Data", 1, &cpu.to_string());
                self.leaf(cpu, 1, "Instruction", 1, &cpu.to_string());
                self.leaf(cpu, 2, "Unified", 2, &cpu.to_string());
                self.leaf(cpu, 3, "Unified", 3, llc);
                self.write(&format!("cpu{cpu}/topology/thread_siblings_list"), siblings);
            }

            /// The topology read from this directory.
            fn read(&self) -> Option<Topology> {
                Topology::from_sysfs(&self.0)
            }
        }

        impl Drop for Sysfs {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        /// The CPUs of each of `topology`'s domains, in domain order.
        fn domain_cpus(topology: &Topology) -> Vec<Vec<usize>> {
            topology
                .domains
                .iter()
                .map(|domain| domain.cpus.to_vec())
                .collect()
        }

        /// The sysfs reader takes the highest Data or Unified leaf by level, requires every CPU
        /// of a domain to agree on it, reads SMT siblings that agree within a domain, and orders
        /// domains by lowest CPU.
        #[test]
        #[cfg_attr(miri, ignore)]
        fn sysfs_reader_is_strict() {
            // Listed out of order, the domains still come in order of lowest CPU. An instruction
            // cache above the last level is ignored, as are entries that are not CPUs.
            let sysfs = Sysfs::new();
            for cpu in [7, 4, 5, 0, 1, 2, 3] {
                sysfs.cpu(cpu, if cpu >= 4 { "4-7" } else { "0-3" }, &cpu.to_string());
                sysfs.leaf(cpu, 4, "Instruction", 4, "0-7");
            }

            // CPU 6 lists its last-level cache first and lower levels after it, beside leaves
            // with a malformed or missing level that name every CPU.
            sysfs.leaf(6, 0, "Unified", 3, "4-7");
            sysfs.leaf(6, 1, "Data", 1, "6");
            sysfs.leaf(6, 2, "Unified", 2, "6");
            sysfs.leaf(6, 3, "Unified", 3, "0-7");
            sysfs.write("cpu6/cache/index3/level", "three");
            sysfs.leaf(6, 5, "Unified", 4, "0-7");
            std::fs::remove_file(sysfs.0.join("cpu6/cache/index5/level")).unwrap();
            sysfs.write("cpu6/topology/thread_siblings_list", "6");
            sysfs.write("cpufreq/policy0/scaling_governor", "performance");
            sysfs.write("online", "0-7");

            // CPUs 0 and 1 share a core. CPU 4 claims a core with CPU 0 in the other domain, CPU
            // 7 claims one with CPU 6, which lists itself alone, and CPU 5's list is malformed,
            // so each of those is a core of its own.
            for (cpu, siblings) in [(0, "0-1"), (1, "0-1"), (4, "0,4"), (5, "5-"), (7, "6-7")] {
                sysfs.write(&format!("cpu{cpu}/topology/thread_siblings_list"), siblings);
            }
            let topology = sysfs.read().unwrap();
            assert_eq!(domain_cpus(&topology), [vec![0, 1, 2, 3], vec![4, 5, 6, 7]]);
            let cores: Vec<usize> = (0..8).map(|cpu| topology.core_of(cpu)).collect();
            assert_eq!(cores, [0, 0, 2, 3, 4, 5, 6, 7]);
            assert_eq!(topology.cores_in(&cpu_set(0..4)), 3);
            assert_eq!(topology.cores_in(&cpu_set(4..8)), 4);

            // A CPU whose list disagrees with its domain leaves that list without a domain, and a
            // malformed list leaves its CPU without one rather than falling back to a lower level.
            sysfs.leaf(2, 3, "Unified", 3, "2-3");
            sysfs.leaf(3, 3, "Unified", 3, "2-3");
            sysfs.leaf(5, 3, "Unified", 3, "garbage");
            let topology = sysfs.read().unwrap();
            assert_eq!(domain_cpus(&topology), [vec![2, 3]]);
            assert_eq!(topology.domain_of(0), None);
            assert_eq!(topology.domain_of(5), None);

            // A CPU past what a mask can hold rejects the topology, as does a missing directory.
            sysfs.leaf(CPU_SETSIZE, 3, "Unified", 3, "0");
            assert!(sysfs.read().is_none());
            let missing = Sysfs::new();
            std::fs::remove_dir_all(&missing.0).unwrap();
            assert!(missing.read().is_none());
        }

        /// A host of two eight-core domains with two threads per core, numbered as a 2x8c/16t
        /// host numbers them: CPUs `c` and `c + 16` share a core. One worker per core partitions
        /// the pool into fixed groups of eight, each homed on both threads of its cores. Counting
        /// threads would find no partition for sixteen workers and size groups of fifteen.
        #[test]
        #[cfg_attr(miri, ignore)]
        fn sysfs_smt_host_partitions_by_core() {
            let sysfs = Sysfs::new();
            for cpu in 0..32 {
                let core = cpu % 16;
                let llc = if core < 8 { "0-7,16-23" } else { "8-15,24-31" };
                sysfs.cpu(cpu, llc, &format!("{core},{}", core + 16));
            }
            let topology = sysfs.read().unwrap();
            let all = cpu_set(0..32);
            assert_eq!(topology.cores_in(&all), 16);
            let partition = topology.partition(&all, 16).unwrap();
            assert_eq!(partition.width, 8);
            let homes: Vec<Vec<usize>> = partition
                .homes
                .iter()
                .map(|(_, mask)| mask.cpus().collect())
                .collect();
            let a: Vec<usize> = (0..8).chain(16..24).collect();
            let b: Vec<usize> = (8..16).chain(24..32).collect();
            assert_eq!(homes, [a, b]);
            assert_eq!(Groups::group_width(&topology, &all), Some(7));

            // One thread of each core allowed gives the same partition.
            assert_eq!(topology.partition(&cpu_set(0..16), 16).unwrap().width, 8);
            assert!(topology.partition(&cpu_set(0..16), 32).is_none());
        }

        /// A host with one last-level cache has a topology of one domain, and its pools are one
        /// unhomed group that tracks no claims and writes no mask.
        #[test]
        #[cfg_attr(miri, ignore)]
        fn sysfs_single_domain_host_stays_ungrouped() {
            let sysfs = Sysfs::new();
            for cpu in 0..8 {
                sysfs.cpu(cpu, "0-7", &cpu.to_string());
            }
            let topology: &'static Topology = Box::leak(Box::new(sysfs.read().unwrap()));
            assert_eq!(domain_cpus(topology), [(0..8).collect::<Vec<_>>()]);
            assert_eq!(Groups::group_width(topology, &cpu_set(0..8)), Some(7));
            let groups = Arc::new(
                Groups::build_in(Some(topology), ThreadPoolBuilder::new(NZUsize!(8))).unwrap(),
            );
            assert_eq!(groups.pool().group_widths(), [8]);
            assert!(groups.affinity.is_none());
            let claims = [groups.root().0, groups.wide(), groups.least_loaded()];
            assert!(claims.iter().all(|lease| matches!(lease, Lease::Untracked)));
        }

        /// A pool whose building thread may use two cores in only one domain of a larger host
        /// keeps the groups that domain sizes, the last one narrower, with a home available to
        /// each full-width group.
        #[test]
        #[cfg_attr(miri, ignore)]
        fn one_allowed_domain_of_a_larger_host_keeps_its_groups() {
            let cpus = allowed_cpus();
            let outside = (0..CPU_SETSIZE).rev().find(|cpu| !cpus.contains(cpu));
            let (Some(outside), 3..) = (outside, cpus.len()) else {
                eprintln!("skipped: needs three allowed CPUs and one other");
                return;
            };

            // Domain a holds every allowed CPU but the last, which shares domain b with a CPU the
            // thread may not use.
            let (a, extra) = cpus.split_at(cpus.len() - 1);
            let lists: Vec<(usize, String)> = a
                .iter()
                .map(|&cpu| (cpu, "a".to_string()))
                .chain([(extra[0], "b".to_string()), (outside, "b".to_string())])
                .collect();
            let topology: &'static Topology =
                Box::leak(Box::new(Topology::from_lists(&lists).unwrap()));
            let width = Groups::group_width(topology, &cpu_set(cpus.iter().copied())).unwrap();
            let groups = Arc::new(
                Groups::build_in(Some(topology), ThreadPoolBuilder::new(NZUsize!(width + 1)))
                    .unwrap(),
            );
            assert_eq!(groups.pool().group_widths(), [width, 1]);
            assert!(groups.affinity.is_some());
            assert!(groups.groups()[0].placeable() && !groups.groups()[1].placeable());
        }

        /// Only domains where a mask allows two cores count as effective for a plan.
        #[test]
        fn effective_domains_need_two_cores() {
            let topology = smt_topology();
            assert_eq!(topology.effective_domains(&cpu_set(0..16)), 2);
            assert_eq!(topology.effective_domains(&cpu_set(0..8)), 1);
            assert_eq!(topology.effective_domains(&cpu_set((0..8).chain([8]))), 1);
            assert_eq!(
                topology.effective_domains(&cpu_set((0..8).chain([8, 12]))),
                1
            );
            assert_eq!(
                topology.effective_domains(&cpu_set((0..8).chain([8, 9]))),
                2
            );
        }

        /// A plan for a building thread that may use two cores in only one domain is one unhomed
        /// group that tracks no claims and writes no mask, unless the plan forces its masks: its
        /// groups then keep their widths and masks, without a home domain.
        #[test]
        #[cfg_attr(miri, ignore)]
        fn plan_in_one_effective_domain() {
            let cpus = allowed_cpus();
            let outside = (0..CPU_SETSIZE).rev().find(|cpu| !cpus.contains(cpu));
            let (Some(outside), 4..) = (outside, cpus.len()) else {
                eprintln!("skipped: needs four allowed CPUs and one other");
                return;
            };
            let (a, extra) = cpus.split_at(cpus.len() - 1);
            let lists: Vec<(usize, String)> = a
                .iter()
                .map(|&cpu| (cpu, "a".to_string()))
                .chain([(extra[0], "b".to_string()), (outside, "b".to_string())])
                .collect();
            let topology: &'static Topology =
                Box::leak(Box::new(Topology::from_lists(&lists).unwrap()));
            let plan = Plan::new([
                Home::new(NZUsize!(2), cpus[..2].iter().copied()),
                Home::new(NZUsize!(2), cpus[2..4].iter().copied()),
            ]);
            let build = |plan: &Plan| {
                Arc::new(
                    Groups::build_planned_in(
                        Some(topology),
                        ThreadPoolBuilder::new(NZUsize!(4)),
                        plan,
                    )
                    .unwrap(),
                )
            };

            let groups = build(&plan);
            assert_eq!(groups.pool().group_widths(), [4]);
            assert!(groups.affinity.is_none());
            let claims = [groups.root().0, groups.wide(), groups.least_loaded()];
            assert!(claims.iter().all(|lease| matches!(lease, Lease::Untracked)));
            drop(claims);
            let masks = groups.pool().broadcast(|_| allowed_cpus());
            assert!(masks.iter().all(|mask| *mask == cpus));

            let forced = build(&plan.with_forced_masks(true));
            assert_eq!(forced.pool().group_widths(), [2, 2]);
            assert!(forced.affinity.is_none());
            assert!(
                forced
                    .groups()
                    .iter()
                    .all(|group| group.home.get().is_none())
            );
            let masks = forced.pool().broadcast(|_| allowed_cpus());
            assert!(masks[..2].iter().all(|mask| mask[..] == cpus[..2]));
            assert!(masks[2..].iter().all(|mask| mask[..] == cpus[2..4]));
        }

        /// A plan gives each group its own width and fixed home, including uneven widths, and
        /// its workers request the home's CPUs. Local work runs on the planned group alone.
        #[test]
        fn plan_builds_uneven_homed_groups() {
            let Some((topology, a, b)) = split_topology() else {
                return;
            };
            let plan = Plan::new([
                Home::new(NZUsize!(1), a.iter().copied()),
                Home::new(NZUsize!(3), b.iter().copied()),
            ]);
            let groups = Arc::new(
                Groups::build_planned_in(
                    Some(topology),
                    ThreadPoolBuilder::new(NZUsize!(4)),
                    &plan,
                )
                .unwrap(),
            );
            assert_eq!(groups.pool().group_widths(), [1, 3]);
            let homes: Vec<_> = groups
                .groups()
                .iter()
                .map(|group| group.home.get().copied())
                .collect();
            assert_eq!(homes, [topology.domain_of(a[0]), topology.domain_of(b[0])]);
            assert!(
                groups
                    .groups()
                    .iter()
                    .all(|group| group.placeable() == (group.width() > 1))
            );
            let masks = groups.pool().broadcast(|_| allowed_cpus());
            assert_eq!(masks[0], a);
            assert!(masks[1..].iter().all(|mask| *mask == b));

            // Local work on the wide group runs on its three workers, planning with its width.
            let strategy = crate::Rayon::with_groups(Arc::clone(&groups));
            assert_eq!(strategy.group_parallelism(1), 3);
            let ran = groups
                .pool()
                .install_in(crate::rayon::Placement::Local(1), || {
                    crate::rayon::current_thread_index()
                });
            assert!(matches!(ran, Some(1..=3)));

            // Widths that do not sum to the worker count give one unhomed group.
            let groups = Groups::build_planned_in(
                Some(topology),
                ThreadPoolBuilder::new(NZUsize!(5)),
                &plan,
            )
            .unwrap();
            assert_eq!(groups.pool().group_widths(), [5]);
            assert!(groups.groups()[0].home.get().is_none());
        }

        /// A planned home ignores CPUs a mask cannot hold and those the building thread may not
        /// use, and has a domain only when the CPUs left lie in one.
        #[test]
        fn plan_home_intersects_the_allowed_cpus() {
            let lists: Vec<_> = (0..16).map(|cpu| (cpu, (cpu / 8).to_string())).collect();
            let topology = Topology::from_lists(&lists).unwrap();
            let allowed = cpu_set(0..12);
            let home = |cpus: &[usize]| {
                let (domain, mask) = topology.plan_home(&allowed, cpus);
                (domain, mask.map(|mask| mask.cpus().collect::<Vec<_>>()))
            };
            assert_eq!(
                home(&[1, 2, CPU_SETSIZE, usize::MAX]),
                (topology.domain_of(1), Some(vec![1, 2]))
            );
            assert_eq!(home(&[7, 8, 13]), (None, Some(vec![7, 8])));
            assert_eq!(home(&[12, 13, usize::MAX]), (None, None));
        }

        /// A plan with CPU masks cannot take over the building thread, whose mask it does not own,
        /// while a plan without masks can.
        #[test]
        fn plan_rejects_masks_for_the_current_thread() {
            let Some((topology, _, b)) = split_topology() else {
                return;
            };
            let build = move |cpus: Vec<usize>| {
                std::thread::spawn(move || {
                    let plan = Plan::new([Home::new(NZUsize!(2), cpus)]);
                    let builder = ThreadPoolBuilder::new(NZUsize!(2)).use_current_thread();
                    Groups::build_planned_in(Some(topology), builder, &plan).is_ok()
                })
                .join()
                .unwrap()
            };
            assert!(!build(b));
            assert!(build(Vec::new()));
        }

        /// A planned group never moves a caller from outside the pool unless the plan allows it.
        #[test]
        fn plan_controls_nudges() {
            let Some((topology, a, b)) = split_topology() else {
                return;
            };
            let original = allowed_cpus();
            for allow in [false, true] {
                let plan = Plan::new([Home::new(NZUsize!(2), b.iter().copied())]).with_nudge(allow);
                let groups = Arc::new(
                    Groups::build_planned_in(
                        Some(topology),
                        ThreadPoolBuilder::new(NZUsize!(2)),
                        &plan,
                    )
                    .unwrap(),
                );
                let masks = groups.pool().broadcast(|_| allowed_cpus());
                assert!(masks.iter().all(|mask| *mask == b));
                Groups::fake_domain(topology.domain_of(a[0]));
                let nudge = groups.nudge(0);
                Groups::fake_domain(None);
                assert_eq!(nudge.is_some(), allow);
                drop(nudge);
                assert_eq!(allowed_cpus(), original);
            }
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
                .partition(&cpu_set(allowed), allowed.len())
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
                    topology.partition(&allowed, parallelism).is_none(),
                    "the partition must reject {case}"
                );
            }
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
            let lists: Vec<(usize, String)> = a
                .iter()
                .map(|&cpu| (cpu, "a".to_string()))
                .chain(b.iter().map(|&cpu| (cpu, "b".to_string())))
                .collect();
            let topology = Box::leak(Box::new(Topology::from_lists(&lists)?));
            Some((topology, a.to_vec(), b.to_vec()))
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
            let groups = Groups::build_in(
                Some(topology),
                ThreadPoolBuilder::new(NZUsize!(2 * width + 1)),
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

        /// Group widths account for the building thread's allowed cores. If no domain has two
        /// allowed cores, the pool has one unhomed group.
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
                Groups::build_in(Some(topology), ThreadPoolBuilder::new(NZUsize!(5))).unwrap();
            restrict_to(&[cpus[0], cpus[3]]);
            let scattered =
                Groups::build_in(Some(topology), ThreadPoolBuilder::new(NZUsize!(5))).unwrap();
            assert!(set_thread_affinity(&inherited), "the mask must be restored");

            // The first build sizes groups of two, and the second gets one unhomed group.
            let widths: Vec<usize> = narrowed.groups().iter().map(Group::width).collect();
            assert_eq!(widths, vec![2, 2, 1]);
            assert!(narrowed.affinity.is_some());
            let widths: Vec<usize> = scattered.groups().iter().map(Group::width).collect();
            assert_eq!(widths, vec![5]);
            assert!(scattered.affinity.is_none());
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
                    Groups::build_in(Some(topology), ThreadPoolBuilder::new(NZUsize!(requested)));
                assert!(set_thread_affinity(&inherited), "the mask must be restored");
                let groups = Arc::new(built.unwrap());

                // Only full-width groups can acquire fixed homes.
                let width = groups.groups()[0].width();
                assert!(
                    groups
                        .groups()
                        .iter()
                        .all(|group| group.home.get().is_none() || group.width() == width),
                    "a fixed home must have the full group width"
                );
                if groups.pool().current_num_threads() == count {
                    assert_eq!(width, domain_width);
                    for (index, group) in groups.groups().iter().enumerate() {
                        assert_eq!(
                            group.home.get().copied(),
                            topology.domain_of(cpus[index * domain_width])
                        );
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
            let groups = Groups::build_in(
                Some(topology),
                ThreadPoolBuilder::new(NZUsize!(a.len() + b.len())),
            )
            .unwrap();
            assert!(set_thread_affinity(&inherited), "the mask must be restored");

            // Each group is homed in its own domain, and its workers run on that domain's CPUs.
            assert_eq!(groups.pool().group_widths(), vec![a.len(), b.len()]);
            let homes: Vec<_> = groups
                .groups()
                .iter()
                .map(|group| group.home.get().copied())
                .collect();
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
                Groups::build_in(Some(topology), ThreadPoolBuilder::new(NZUsize!(width + 1)))
                    .unwrap(),
            );
            assert_eq!(groups.pool().group_widths(), vec![width, 1]);

            // Domain b homes the full group, and a later call from domain a changes no mask.
            for home in [&b, &a] {
                Groups::fake_domain(topology.domain_of(home[0]));
                let lease = groups.local();
                assert_eq!(lease.is_some(), home == &b);
                Groups::fake_domain(None);
                assert_eq!(
                    groups.groups()[0].home.get().copied(),
                    topology.domain_of(b[0])
                );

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

        /// A worker applies a usable mask request within its inherited mask and falls back to the
        /// inherited mask when a request leaves it fewer cores than required, counting the
        /// threads of one core once.
        #[test]
        #[cfg_attr(miri, ignore)]
        fn unusable_mask_restores_inherited_mask() {
            let Some((topology, _, b)) = split_topology() else {
                return;
            };
            let groups =
                Groups::build_in(Some(topology), ThreadPoolBuilder::new(NZUsize!(2))).unwrap();
            let requested = cpu_set(b.iter().copied());

            // The same CPUs of domain b, where the first two are threads of one core.
            let lists: Vec<(usize, String)> = b.iter().map(|&cpu| (cpu, "b".to_string())).collect();
            let smt = Topology::from_lists(&lists)
                .unwrap()
                .with_siblings(&[&b[..2]]);
            let pair = cpu_set(b[..2].iter().copied());

            // On a worker, request a narrowing mask, then one core's two threads where a home
            // needs two cores, then a narrowing mask again, and then an empty one.
            let (inherited, narrowed, one_core, emptied) = groups.pool().install(|| {
                let inherited = allowed_cpus();
                apply_mask(topology, Some(requested), 2);
                let narrowed = allowed_cpus();
                apply_mask(&smt, Some(pair), 2);
                let one_core = allowed_cpus();
                apply_mask(topology, Some(requested), 2);
                apply_mask(topology, Some(CpuSet::empty()), 1);
                (inherited, narrowed, one_core, allowed_cpus())
            });
            assert_eq!(narrowed, b);
            assert_eq!(one_core, inherited);
            assert_eq!(emptied, inherited);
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
                Groups::build_in(Some(topology), ThreadPoolBuilder::new(NZUsize!(a.len())))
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

        /// A domain with fewer allowed cores than a full group has workers takes no home and moves
        /// no worker, while a domain with enough allowed cores takes one.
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
                        Groups::build_in(
                            Some(topology),
                            ThreadPoolBuilder::new(NZUsize!(parallelism)),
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
                    assert!(
                        groups
                            .groups()
                            .iter()
                            .all(|group| group.home.get().is_none())
                    );
                    let masks = groups.pool().broadcast(|_| allowed_cpus());
                    assert!(masks.iter().all(|mask| mask == &cpus));

                    // A call from the wide domain homes a group there.
                    Groups::fake_domain(topology.domain_of(wide[0]));
                    let lease = groups.local();
                    Groups::fake_domain(None);
                    let lease = lease.expect("the wide domain must take a home");
                    assert_eq!(
                        groups.groups()[lease.group()].home.get().copied(),
                        topology.domain_of(wide[0])
                    );
                }
            }
        }

        /// A domain whose allowed threads outnumber a full group's workers but whose cores do not
        /// takes no home and moves no worker, while a domain with a core per worker takes one.
        #[test]
        #[cfg_attr(miri, ignore)]
        fn narrow_smt_domain_takes_no_home() {
            let cpus = allowed_cpus();
            let Some(selected) = cpus.get(..7) else {
                eprintln!("skipped: needs seven allowed CPUs");
                return;
            };

            // A domain of three single-thread cores beside a domain of two cores of two threads.
            let (wide, narrow) = selected.split_at(3);
            let lists: Vec<(usize, String)> = wide
                .iter()
                .map(|&cpu| (cpu, "wide".to_string()))
                .chain(narrow.iter().map(|&cpu| (cpu, "narrow".to_string())))
                .collect();
            let topology: &'static Topology = Box::leak(Box::new(
                Topology::from_lists(&lists)
                    .unwrap()
                    .with_siblings(&[&narrow[..2], &narrow[2..]]),
            ));

            // Pools of one full group, and of one full group plus a narrower remainder.
            for parallelism in [3, 4] {
                let groups = Arc::new(
                    Groups::build_in(
                        Some(topology),
                        ThreadPoolBuilder::new(NZUsize!(parallelism)),
                    )
                    .unwrap(),
                );
                assert_eq!(groups.groups()[0].width(), 3);

                // The narrow domain's four threads would fit the group but its two cores do not,
                // so a call from there gets no group, no home is assigned, and no mask changes.
                Groups::fake_domain(topology.domain_of(narrow[0]));
                let lease = groups.local();
                Groups::fake_domain(None);
                assert!(lease.is_none());
                assert!(
                    groups
                        .groups()
                        .iter()
                        .all(|group| group.home.get().is_none())
                );
                let masks = groups.pool().broadcast(|_| allowed_cpus());
                assert!(masks.iter().all(|mask| mask == &cpus));

                // A call from the wide domain homes a group there.
                Groups::fake_domain(topology.domain_of(wide[0]));
                let lease = groups.local();
                Groups::fake_domain(None);
                let lease = lease.expect("the wide domain must take a home");
                assert_eq!(
                    groups.groups()[lease.group()].home.get().copied(),
                    topology.domain_of(wide[0])
                );
            }
        }

        /// Groups homed in domain `b`, their homing lease, and the CPUs of domains `a` and `b`.
        type Homed = (Arc<Groups>, Lease, Vec<usize>, Vec<usize>);

        /// Groups of `a.len()` workers over a split topology, with the group homed in domain `b`.
        fn homed() -> Option<Homed> {
            let (topology, a, b) = split_topology()?;
            let groups = Arc::new(
                Groups::build_in(Some(topology), ThreadPoolBuilder::new(NZUsize!(a.len())))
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
                Groups::build_in(Some(topology), ThreadPoolBuilder::new(NZUsize!(2))).unwrap();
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
            let other = Groups::build_in(None, ThreadPoolBuilder::new(NZUsize!(1))).unwrap();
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
