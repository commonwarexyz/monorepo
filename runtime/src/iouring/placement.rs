//! Homes of pool workers in last-level cache domains.
//!
//! With [`Affinity::CacheDomain`], the runner plans a home for each pool
//! worker at start (see [`Topology::plan`]) and keeps the starting thread's
//! mask in [`Placement`], which restores it on worker zero and gives it to the
//! threads the runtime creates. The module documentation of
//! [`crate::iouring`] describes the behavior users see.
//!
//! The host topology is read from sysfs once per process. Under Miri and Loom
//! there is none, and tests see only a topology they inject, so they write
//! masks only on request.
//!
//! `commonware_parallel` keeps its own snapshot of the same topology for its
//! strategy groups. Both take a CPU's last-level cache to be its highest-level
//! Data or Unified cache leaf, so on a consistent sysfs both find the same
//! domains.

use std::{cmp::Reverse, fmt, marker::PhantomData};

/// How the runner sets the CPU affinity of its threads.
///
/// See [CPU Affinity](crate::iouring#cpu-affinity) for the full behavior.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Affinity {
    /// Write no mask: every runtime thread keeps the mask of the thread that
    /// creates it, starting with the thread calling [`crate::Runner::start`].
    #[default]
    Inherit,
    /// Home each pool worker to the allowed CPUs of one last-level cache
    /// domain, starting with the caller's domain and packing workers into as
    /// few domains as their core counts allow.
    ///
    /// Opt in when one runner owns the machine or its cpuset and the latency
    /// of wakes and offloaded work matters. Runners are not coordinated, in
    /// one process or across processes, and threads a task creates itself
    /// inherit its worker's home.
    CacheDomain,
}

/// Byte size of `cpu_set_t`, as passed to the affinity syscalls.
const CPU_SET_BYTES: usize = size_of::<libc::cpu_set_t>();

/// Number of CPUs a `cpu_set_t` can represent.
const CPU_SETSIZE: usize = libc::CPU_SETSIZE as usize;

/// A CPU affinity mask.
#[derive(Clone, Copy)]
pub struct CpuSet(libc::cpu_set_t);

impl CpuSet {
    /// The empty set.
    const fn empty() -> Self {
        // SAFETY: an all-zero cpu_set_t is the valid empty set.
        Self(unsafe { std::mem::zeroed() })
    }

    /// Adds `cpu`, which must be below `CPU_SETSIZE`.
    fn set(&mut self, cpu: usize) {
        assert!(cpu < CPU_SETSIZE, "cpu must be below CPU_SETSIZE");

        // SAFETY: cpu is below CPU_SETSIZE (asserted above) and the set is
        // valid.
        unsafe { libc::CPU_SET(cpu, &mut self.0) };
    }

    /// Whether `cpu` is in the set (`false` at or past `CPU_SETSIZE`).
    fn contains(&self, cpu: usize) -> bool {
        // SAFETY: cpu is below CPU_SETSIZE (checked first) and the set is
        // valid.
        cpu < CPU_SETSIZE && unsafe { libc::CPU_ISSET(cpu, &self.0) }
    }

    /// The CPUs in the set, in ascending order.
    fn cpus(&self) -> impl Iterator<Item = usize> + '_ {
        (0..CPU_SETSIZE).filter(|&cpu| self.contains(cpu))
    }

    /// Whether the set is empty.
    #[cfg_attr(all(not(test), any(miri, feature = "loom")), allow(dead_code))]
    fn is_empty(&self) -> bool {
        self.cpus().next().is_none()
    }

    /// The CPUs in both sets.
    fn intersection(&self, other: &Self) -> Self {
        let mut both = Self::empty();
        for cpu in self.cpus().filter(|&cpu| other.contains(cpu)) {
            both.set(cpu);
        }
        both
    }

    /// The set from a sysfs CPU list such as `0-7,16-23`, or `None` when the
    /// list is empty, malformed, or names a CPU at or past `CPU_SETSIZE`.
    #[cfg_attr(all(not(test), any(miri, feature = "loom")), allow(dead_code))]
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

    /// The calling thread's affinity mask, or `None` when the kernel refuses
    /// the query, as it does when the possible-CPU count exceeds the set's
    /// capacity.
    pub fn current() -> Option<Self> {
        let mut mask = Self::empty();

        // SAFETY: pid 0 is the calling thread, and the set is a valid cpu_set_t
        // of CPU_SET_BYTES bytes.
        if unsafe { libc::sched_getaffinity(0, CPU_SET_BYTES, &mut mask.0) } != 0 {
            return None;
        }
        Some(mask)
    }

    /// Applies the set to the calling thread. Returns `false` when the kernel
    /// refuses, which leaves the thread's mask unchanged.
    pub fn apply(&self) -> bool {
        // SAFETY: pid 0 is the calling thread, and the set is a valid cpu_set_t
        // of CPU_SET_BYTES bytes.
        unsafe { libc::sched_setaffinity(0, CPU_SET_BYTES, &self.0) == 0 }
    }
}

impl PartialEq for CpuSet {
    fn eq(&self, other: &Self) -> bool {
        // SAFETY: both sets are valid cpu_set_t values.
        unsafe { libc::CPU_EQUAL(&self.0, &other.0) }
    }
}

impl Eq for CpuSet {}

impl fmt::Debug for CpuSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.cpus()).finish()
    }
}

/// The CPU the calling thread runs on, or `None` when the query fails. The
/// answer is advisory, since the thread may migrate right after.
fn current_cpu() -> Option<usize> {
    // SAFETY: sched_getcpu takes no arguments and only returns a value (-1
    // on error).
    usize::try_from(unsafe { libc::sched_getcpu() }).ok()
}

/// The host's last-level cache domains and SMT cores.
pub struct Topology {
    /// Each domain's CPUs, ordered by lowest CPU. Domains are disjoint.
    domains: Box<[CpuSet]>,
    /// The core of each CPU, as the lowest CPU among its SMT siblings, indexed
    /// by CPU. A CPU past the end is a core of its own.
    cores: Box<[usize]>,
}

impl Topology {
    /// Builds the topology from `(cpu, last-level cache CPUs, SMT siblings)`
    /// entries. A domain is a cache list that every CPU it names reports as
    /// its own, so a CPU without an entry, without a cache list, missing from
    /// its own list, or naming a list another CPU of it disagrees with has no
    /// domain. A CPU missing from its own sibling list is a core of its own.
    /// Returns `None` when no domain remains or a CPU is at or past
    /// `CPU_SETSIZE`, since no mask could hold it.
    #[cfg_attr(all(not(test), any(miri, feature = "loom")), allow(dead_code))]
    fn from_entries(entries: &[(usize, Option<CpuSet>, Option<CpuSet>)]) -> Option<Self> {
        if entries.iter().any(|(cpu, _, _)| *cpu >= CPU_SETSIZE) {
            return None;
        }
        let max_cpu = entries.iter().map(|(cpu, _, _)| *cpu).max()?;
        let mut reported: Vec<Option<CpuSet>> = vec![None; max_cpu + 1];
        let mut cores: Vec<usize> = (0..=max_cpu).collect();
        for (cpu, llc, siblings) in entries {
            if let Some(siblings) = siblings.filter(|siblings| siblings.contains(*cpu)) {
                cores[*cpu] = siblings.cpus().next().unwrap_or(*cpu);
            }
            reported[*cpu] = llc.filter(|llc| llc.contains(*cpu));
        }

        // Each CPU reports one list containing itself, so accepted domains are
        // disjoint.
        let mut domains: Vec<CpuSet> = Vec::new();
        for llc in reported.iter().flatten() {
            let agreed = llc
                .cpus()
                .all(|cpu| reported.get(cpu).copied().flatten() == Some(*llc));
            if agreed && !domains.contains(llc) {
                domains.push(*llc);
            }
        }

        // Ties between domains break by lowest CPU rather than discovery
        // order.
        domains.sort_by_key(|domain| domain.cpus().next());
        (!domains.is_empty()).then(|| Self {
            domains: domains.into_boxed_slice(),
            cores: cores.into_boxed_slice(),
        })
    }

    /// The CPUs sharing the highest-level Data or Unified cache under
    /// `cpu_dir`, or `None` when no such leaf exists or its list does not
    /// parse. The `cache/index*` leaf of the last-level cache varies by
    /// architecture, so every leaf is inspected. A malformed last-level list
    /// leaves the CPU without a domain rather than falling back to a lower
    /// level.
    #[cfg(any(test, not(any(miri, feature = "loom"))))]
    fn llc(cpu_dir: &std::path::Path) -> Option<CpuSet> {
        let mut leaves: Vec<_> = std::fs::read_dir(cpu_dir.join("cache"))
            .ok()?
            .flatten()
            .filter(|entry| entry.file_name().to_string_lossy().starts_with("index"))
            .map(|entry| entry.path())
            .collect();
        leaves.sort();
        let read =
            |leaf: &std::path::Path, name: &str| std::fs::read_to_string(leaf.join(name)).ok();
        let mut best: Option<(u32, std::path::PathBuf)> = None;
        for leaf in leaves {
            let Some(kind) = read(&leaf, "type") else {
                continue;
            };
            if !matches!(kind.trim(), "Data" | "Unified") {
                continue;
            }
            let Some(level) = read(&leaf, "level").and_then(|level| level.trim().parse().ok())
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
    /// `/sys/devices/system/cpu`. Entries other than `cpu` followed by digits
    /// are ignored. Returns `None` when the directory is unreadable or
    /// [`Self::from_entries`] rejects what it holds.
    #[cfg(any(test, not(any(miri, feature = "loom"))))]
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
            let siblings = std::fs::read_to_string(path.join("topology/thread_siblings_list"))
                .ok()
                .and_then(|list| CpuSet::parse(&list));
            entries.push((cpu, Self::llc(&path), siblings));
        }
        Self::from_entries(&entries)
    }

    /// The number of distinct cores among the CPUs of `mask`.
    fn cores_in(&self, mask: &CpuSet) -> usize {
        let mut cores = CpuSet::empty();
        for cpu in mask.cpus() {
            cores.set(self.cores.get(cpu).copied().unwrap_or(cpu));
        }
        cores.cpus().count()
    }

    /// The home of each of `workers` pool workers, given the starting thread's
    /// `allowed` CPUs and the `caller` CPU it runs on, or `None` when homing
    /// does not apply: one worker, an allowed CPU outside every domain, or
    /// fewer than two domains with at least two allowed cores.
    ///
    /// Domains are ordered with the caller's first, then by allowed cores
    /// (most first), then by lowest CPU. Workers fill them in contiguous
    /// blocks (see [`pack`]), and a home is every allowed CPU of its domain.
    fn plan(&self, allowed: &CpuSet, caller: Option<usize>, workers: usize) -> Option<Vec<CpuSet>> {
        if workers <= 1
            || allowed
                .cpus()
                .any(|cpu| !self.domains.iter().any(|domain| domain.contains(cpu)))
        {
            return None;
        }
        let mut usable: Vec<(usize, CpuSet, usize)> = self
            .domains
            .iter()
            .enumerate()
            .filter_map(|(index, domain)| {
                let mask = domain.intersection(allowed);
                let cores = self.cores_in(&mask);
                (cores >= 2).then_some((index, mask, cores))
            })
            .collect();
        if usable.len() < 2 {
            return None;
        }
        let first = caller.and_then(|cpu| {
            usable
                .iter()
                .find(|(_, mask, _)| mask.contains(cpu))
                .map(|(index, _, _)| *index)
        });
        usable.sort_by_key(|&(index, _, cores)| (Some(index) != first, Reverse(cores), index));
        let cores: Vec<usize> = usable.iter().map(|&(_, _, cores)| cores).collect();
        let blocks = pack(&cores, workers);
        Some(
            usable
                .iter()
                .zip(blocks)
                .flat_map(|(&(_, mask, _), count)| std::iter::repeat_n(mask, count))
                .collect(),
        )
    }
}

/// Splits `workers` into block sizes for domains with `cores` allowed cores
/// each, in order. `cores` must not be empty.
///
/// Each domain takes up to its core count until every worker has a block, so
/// no domain holds more workers than cores while another has room. When the
/// workers exceed every core, the rest go one at a time to each domain in
/// turn. A last block of one worker takes a second from the block before it
/// when that leaves at least two there. Otherwise the lone worker stays,
/// since moving it would put more workers than cores in a domain.
fn pack(cores: &[usize], workers: usize) -> Vec<usize> {
    debug_assert!(!cores.is_empty(), "pack needs at least one domain");
    let mut blocks = vec![0; cores.len()];
    let mut left = workers;
    for (block, &cores) in blocks.iter_mut().zip(cores) {
        let take = left.min(cores);
        *block = take;
        left -= take;
    }
    for turn in 0..left {
        blocks[turn % cores.len()] += 1;
    }
    let used = blocks.iter().take_while(|&&block| block > 0).count();
    if used >= 2 && blocks[used - 1] == 1 && blocks[used - 2] > 2 {
        blocks[used - 2] -= 1;
        blocks[used - 1] = 2;
    }
    blocks
}

#[cfg(test)]
std::thread_local! {
    /// The topology a test injected for runners started on this thread.
    static INJECTED: std::cell::RefCell<Option<std::rc::Rc<Topology>>> =
        const { std::cell::RefCell::new(None) };
}

/// Calls `f` with the host topology, or returns `None` when there is none.
/// Tests see only an injected topology.
fn with_topology<R>(f: impl FnOnce(&Topology) -> R) -> Option<R> {
    cfg_if::cfg_if! {
        if #[cfg(test)] {
            let topology = INJECTED.with(|injected| injected.borrow().clone())?;
            Some(f(&topology))
        } else if #[cfg(any(miri, feature = "loom"))] {
            let _ = f;
            None
        } else {
            static TOPOLOGY: std::sync::OnceLock<Option<Topology>> = std::sync::OnceLock::new();
            TOPOLOGY
                .get_or_init(|| Topology::from_sysfs("/sys/devices/system/cpu".as_ref()))
                .as_ref()
                .map(f)
        }
    }
}

/// The homes of a runner's pool workers and the starting thread's mask.
pub struct Placement {
    /// The starting thread's mask, restored on worker zero and given to
    /// strategy pools and to dedicated and blocking threads.
    inherited: CpuSet,
    /// The home of each pool worker, by index.
    homes: Box<[CpuSet]>,
    /// The mask each pool worker read after homing itself, with its index.
    #[cfg(test)]
    pub entered: commonware_utils::sync::Mutex<Vec<(usize, Option<CpuSet>)>>,
}

impl Placement {
    /// The homes of `workers` pool workers started from the calling thread, or
    /// `None` when homing does not apply. Makes no affinity syscall with
    /// [`Affinity::Inherit`], with one worker, or without a topology.
    pub fn detect(workers: usize, affinity: Affinity) -> Option<Self> {
        if affinity == Affinity::Inherit || workers <= 1 {
            return None;
        }
        with_topology(|topology| {
            let inherited = CpuSet::current()?;
            let homes = topology.plan(&inherited, current_cpu(), workers)?;
            Some(Self {
                inherited,
                homes: homes.into_boxed_slice(),
                #[cfg(test)]
                entered: Default::default(),
            })
        })
        .flatten()
    }

    /// The starting thread's mask.
    pub const fn inherited(&self) -> CpuSet {
        self.inherited
    }

    /// The home of pool worker `index`.
    #[cfg(test)]
    pub fn home(&self, index: usize) -> CpuSet {
        self.homes[index]
    }

    /// Moves the calling thread, pool worker `index`, to its home. Returns
    /// `false` when the kernel refuses, after requesting the starting mask
    /// instead, so a refused worker does not keep the mask of the thread that
    /// started it.
    pub fn enter(&self, index: usize) -> bool {
        let entered = self.homes[index].apply();
        if !entered {
            self.inherited.apply();
        }
        #[cfg(test)]
        self.entered.lock().push((index, CpuSet::current()));
        entered
    }

    /// Moves the runner's thread to worker zero's home and returns a guard
    /// that restores the starting mask when dropped, including on unwind, or
    /// `None` when the kernel refused the move.
    pub fn enter_runner(&self) -> Option<Restore> {
        self.enter(0).then(|| Restore::new(self.inherited))
    }

    /// Runs `f`, which creates threads, under the starting mask, and then
    /// restores the calling thread's mask, including on unwind. Makes no
    /// write when the thread already has the starting mask or its mask cannot
    /// be read.
    pub fn widened<R>(&self, f: impl FnOnce() -> R) -> R {
        let restore = CpuSet::current()
            .filter(|current| *current != self.inherited && self.inherited.apply())
            .map(Restore::new);
        let output = f();
        drop(restore);
        output
    }
}

/// Requests a thread's earlier mask when dropped. It applies to the thread
/// that drops it, so it cannot move to another thread.
pub struct Restore(CpuSet, PhantomData<*const ()>);

impl Restore {
    /// A guard that requests `mask` for the calling thread when dropped.
    const fn new(mask: CpuSet) -> Self {
        Self(mask, PhantomData)
    }
}

impl Drop for Restore {
    fn drop(&mut self) {
        self.0.apply();
    }
}

#[cfg(test)]
#[commonware_macros::test_group("miri")]
pub mod tests {
    use super::*;
    use std::{
        fs,
        panic::{AssertUnwindSafe, catch_unwind},
        path::{Path, PathBuf},
        rc::Rc,
        sync::atomic::{AtomicUsize, Ordering},
    };

    /// The set of `cpus`.
    pub fn set(cpus: impl IntoIterator<Item = usize>) -> CpuSet {
        let mut set = CpuSet::empty();
        for cpu in cpus {
            set.set(cpu);
        }
        set
    }

    /// The CPUs of `set`.
    pub fn cpus(set: &CpuSet) -> Vec<usize> {
        set.cpus().collect()
    }

    /// Reports that a test that needs the host's affinity skipped, and why.
    pub fn skip(test: &str, reason: &str) {
        eprintln!("{test}: skipped, {reason}");
    }

    /// A topology with `domains`, and SMT threads as `(cpu, core)` pairs.
    pub fn topology(domains: &[Vec<usize>], smt: &[(usize, usize)]) -> Topology {
        let entries: Vec<_> = domains
            .iter()
            .flat_map(|domain| {
                let llc = set(domain.iter().copied());
                domain.iter().map(move |&cpu| {
                    let core = smt
                        .iter()
                        .find(|&&(thread, _)| thread == cpu)
                        .map_or(cpu, |&(_, core)| core);
                    let siblings = smt
                        .iter()
                        .filter(|&&(_, other)| other == core)
                        .map(|&(thread, _)| thread)
                        .chain([core, cpu]);
                    (cpu, Some(llc), Some(set(siblings)))
                })
            })
            .collect();
        Topology::from_entries(&entries).expect("the topology must be valid")
    }

    /// Injects `topology` for runners started on this thread until the
    /// guard drops.
    pub fn inject(topology: Topology) -> impl Drop {
        struct Injected;
        impl Drop for Injected {
            fn drop(&mut self) {
                INJECTED.with(|injected| injected.borrow_mut().take());
            }
        }
        INJECTED.with(|injected| *injected.borrow_mut() = Some(Rc::new(topology)));
        Injected
    }

    /// The CPUs of `range`.
    fn range(range: std::ops::Range<usize>) -> Vec<usize> {
        range.collect()
    }

    /// The contiguous blocks of equal homes, with each block's size.
    fn blocks(homes: &[CpuSet]) -> Vec<(usize, CpuSet)> {
        let mut blocks: Vec<(usize, CpuSet)> = Vec::new();
        for home in homes {
            match blocks.last_mut() {
                Some((count, last)) if last == home => *count += 1,
                _ => blocks.push((1, *home)),
            }
        }
        blocks
    }

    /// A sysfs CPU directory in a temporary directory, removed on drop.
    struct Sysfs(PathBuf);

    impl Sysfs {
        /// An empty directory.
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let root = std::env::temp_dir().join(format!(
                "commonware_iouring_sysfs_{}_{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&root).unwrap();
            Self(root)
        }

        /// Writes `contents` to `path` under the root.
        fn write(&self, path: &str, contents: &str) -> &Self {
            let path = self.0.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, contents).unwrap();
            self
        }

        /// Adds cache leaf `index` of `cpu`.
        fn leaf(&self, cpu: usize, index: usize, kind: &str, level: u32, list: &str) -> &Self {
            let leaf = format!("cpu{cpu}/cache/index{index}");
            self.write(&format!("{leaf}/type"), &format!("{kind}\n"))
                .write(&format!("{leaf}/level"), &format!("{level}\n"))
                .write(&format!("{leaf}/shared_cpu_list"), &format!("{list}\n"))
        }

        /// Adds `cpu` with a private L1 and L2 and the last-level `list`.
        fn cpu(&self, cpu: usize, list: &str) -> &Self {
            self.leaf(cpu, 3, "Unified", 3, list)
                .leaf(cpu, 0, "Data", 1, &cpu.to_string())
                .leaf(cpu, 1, "Instruction", 1, &cpu.to_string())
                .leaf(cpu, 2, "Unified", 2, &cpu.to_string())
                .write(
                    &format!("cpu{cpu}/topology/thread_siblings_list"),
                    &cpu.to_string(),
                )
        }

        /// The topology read from this directory.
        fn read(&self) -> Option<Topology> {
            Topology::from_sysfs(&self.0)
        }

        /// The root directory.
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for Sysfs {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn test_parse_lists() {
        assert_eq!(CpuSet::parse("0-3,8\n"), Some(set([0, 1, 2, 3, 8])));
        assert_eq!(CpuSet::parse("5"), Some(set([5])));
        assert_eq!(CpuSet::parse(""), None);
        assert_eq!(CpuSet::parse("3-1"), None);
        assert_eq!(CpuSet::parse("0-"), None);
        assert_eq!(CpuSet::parse("0-x"), None);
        assert_eq!(CpuSet::parse("0,,1"), None);
        assert_eq!(CpuSet::parse(&format!("0-{CPU_SETSIZE}")), None);
        assert_eq!(CpuSet::parse("99999999999999999999999"), None);
    }

    #[test]
    fn test_domains_need_every_cpu_to_agree() {
        // CPU 1 reports a list without CPU 2 and 3, so their list is not a
        // domain, and CPUs 2 and 3 have none.
        let entries = [
            (0, Some(set([0, 1])), None),
            (1, Some(set([0, 1])), None),
            (2, Some(set([1, 2, 3])), None),
            (3, Some(set([1, 2, 3])), None),
        ];
        let topology = Topology::from_entries(&entries).unwrap();
        assert_eq!(&*topology.domains, [set([0, 1])]);
        assert_eq!(topology.plan(&set(0..4), None, 2), None);

        // A CPU without a list leaves the list naming it without a domain.
        let entries = [
            (0, Some(set([0, 1])), None),
            (1, None, None),
            (2, Some(set([2, 3])), None),
            (3, Some(set([2, 3])), None),
        ];
        let topology = Topology::from_entries(&entries).unwrap();
        assert_eq!(&*topology.domains, [set([2, 3])]);

        // So does a CPU with no entry at all, and one missing from its own
        // list.
        let entries = [(0, Some(set([0, 1])), None)];
        assert!(Topology::from_entries(&entries).is_none());
        let entries = [(0, Some(set([1, 2])), None), (1, Some(set([1, 2])), None)];
        assert!(Topology::from_entries(&entries).is_none());

        // Domains are ordered by lowest CPU, whatever the discovery order.
        let entries = [
            (9, Some(set([8, 9])), None),
            (8, Some(set([8, 9])), None),
            (1, Some(set([0, 1])), None),
            (0, Some(set([0, 1])), None),
        ];
        let topology = Topology::from_entries(&entries).unwrap();
        assert_eq!(&*topology.domains, [set([0, 1]), set([8, 9])]);

        // A CPU that no mask can hold rejects the topology.
        let entries = [
            (0, Some(set([0, 1])), None),
            (1, Some(set([0, 1])), None),
            (CPU_SETSIZE, None, None),
        ];
        assert!(Topology::from_entries(&entries).is_none());
    }

    #[cfg_attr(miri, ignore)]
    #[test]
    fn test_sysfs_reads_the_highest_data_or_unified_leaf() {
        let sysfs = Sysfs::new();
        for cpu in 0..4 {
            sysfs.cpu(cpu, if cpu < 2 { "0-1" } else { "2-3" });
        }

        // An instruction cache above the last level is ignored, as are
        // entries that are not CPUs.
        sysfs
            .leaf(0, 4, "Instruction", 4, "0-3")
            .leaf(1, 4, "Instruction", 4, "0-3")
            .write("cpufreq/policy0/scaling_governor", "performance")
            .write("cpuidle/current_driver", "none")
            .write("cpu/x", "")
            .write("online", "0-3");
        let topology = sysfs.read().unwrap();
        assert_eq!(&*topology.domains, [set([0, 1]), set([2, 3])]);
        let homes = topology.plan(&set(0..4), Some(3), 4).unwrap();
        assert_eq!(blocks(&homes), [(2, set([2, 3])), (2, set([0, 1]))]);

        // SMT siblings come from the topology directory.
        sysfs
            .write("cpu0/topology/thread_siblings_list", "0-1")
            .write("cpu1/topology/thread_siblings_list", "0-1");
        let topology = sysfs.read().unwrap();
        assert_eq!(topology.plan(&set(0..4), Some(3), 4), None);

        // The level picks the leaf, not its index, and a leaf without a
        // readable level is skipped.
        let sysfs = Sysfs::new();
        for cpu in 0..4 {
            let list = if cpu < 2 { "0-1" } else { "2-3" };
            sysfs
                .leaf(cpu, 0, "Unified", 3, list)
                .leaf(cpu, 1, "Data", 1, &cpu.to_string())
                .leaf(cpu, 2, "Unified", 2, &cpu.to_string())
                .leaf(cpu, 3, "Unified", 4, "0-3");
            fs::remove_file(sysfs.path().join(format!("cpu{cpu}/cache/index3/level"))).unwrap();
        }
        assert_eq!(&*sysfs.read().unwrap().domains, [set([0, 1]), set([2, 3])]);
    }

    #[cfg_attr(miri, ignore)]
    #[test]
    fn test_sysfs_faults_leave_cpus_without_a_domain() {
        // A malformed last-level list does not fall back to the L2.
        let sysfs = Sysfs::new();
        sysfs
            .cpu(0, "0-1")
            .cpu(1, "garbage")
            .cpu(2, "2-3")
            .cpu(3, "2-3");
        let topology = sysfs.read().unwrap();
        assert_eq!(&*topology.domains, [set([2, 3])]);
        assert_eq!(topology.plan(&set(0..4), None, 2), None);

        // Neither does an empty one.
        sysfs.cpu(1, "");
        assert_eq!(&*sysfs.read().unwrap().domains, [set([2, 3])]);

        // A CPU without a cache directory has no domain either.
        sysfs.cpu(1, "0-1");
        fs::remove_dir_all(sysfs.path().join("cpu1/cache")).unwrap();
        assert_eq!(&*sysfs.read().unwrap().domains, [set([2, 3])]);

        // A CPU past what a mask can hold rejects the topology.
        sysfs.cpu(1, "0-1").cpu(CPU_SETSIZE, "0");
        assert!(sysfs.read().is_none());

        // So does a missing directory.
        let missing = Sysfs::new();
        fs::remove_dir_all(missing.path()).unwrap();
        assert!(missing.read().is_none());
    }

    #[cfg_attr(miri, ignore)]
    #[test]
    fn test_sysfs_detection_does_not_fail() {
        // The host may have any topology, or none readable.
        let root = Path::new("/sys/devices/system/cpu");
        if let Some(topology) = Topology::from_sysfs(root) {
            assert!(!topology.domains.is_empty());
            if let Some(allowed) = CpuSet::current() {
                let _ = topology.plan(&allowed, current_cpu(), 4);
            }
        }
    }

    #[test]
    fn test_pack_blocks() {
        assert_eq!(pack(&[8, 8], 2), [2, 0]);
        assert_eq!(pack(&[8, 8], 8), [8, 0]);
        assert_eq!(pack(&[8, 8], 12), [8, 4]);
        assert_eq!(pack(&[8, 8], 16), [8, 8]);

        // Workers beyond every core go to each domain in turn.
        assert_eq!(pack(&[8, 8], 19), [10, 9]);
        assert_eq!(pack(&[2, 3], 8), [4, 4]);

        // A lone last worker takes a second from the block before it when
        // that leaves two there.
        assert_eq!(pack(&[8, 8], 9), [7, 2]);
        assert_eq!(pack(&[3, 2], 4), [2, 2]);

        // Otherwise it stays alone rather than exceed a domain's cores.
        assert_eq!(pack(&[2, 2, 2], 3), [2, 1, 0]);
        assert_eq!(pack(&[2, 2, 2], 5), [2, 2, 1]);
    }

    #[test]
    fn test_plan_two_domains() {
        let topology = topology(&[range(16..24), range(24..32)], &[]);
        let allowed = set(16..32);
        let low = set(16..24);
        let high = set(24..32);

        // One worker is never homed.
        assert_eq!(topology.plan(&allowed, Some(20), 1), None);

        // A pool that fits the caller's domain stays in it.
        let homes = topology.plan(&allowed, Some(27), 8).unwrap();
        assert_eq!(blocks(&homes), [(8, high)]);
        let homes = topology.plan(&allowed, Some(18), 4).unwrap();
        assert_eq!(blocks(&homes), [(4, low)]);

        // A larger pool continues in the next domain.
        let homes = topology.plan(&allowed, Some(18), 16).unwrap();
        assert_eq!(blocks(&homes), [(8, low), (8, high)]);
        let homes = topology.plan(&allowed, Some(30), 12).unwrap();
        assert_eq!(blocks(&homes), [(8, high), (4, low)]);

        // Without a known caller, the lowest domain comes first.
        let homes = topology.plan(&allowed, None, 4).unwrap();
        assert_eq!(blocks(&homes), [(4, low)]);
    }

    #[test]
    fn test_plan_four_domains() {
        let topology = topology(
            &[range(0..8), range(8..16), range(16..24), range(24..32)],
            &[],
        );
        let allowed = set(0..32);
        let homes = topology.plan(&allowed, Some(13), 20).unwrap();
        assert_eq!(
            blocks(&homes),
            [(8, set(8..16)), (8, set(0..8)), (4, set(16..24))]
        );

        // A domain with fewer allowed cores comes after the others.
        let allowed = set((0..8).chain(10..32));
        let homes = topology.plan(&allowed, Some(2), 26).unwrap();
        assert_eq!(
            blocks(&homes),
            [
                (8, set(0..8)),
                (8, set(16..24)),
                (8, set(24..32)),
                (2, set(10..16))
            ]
        );
    }

    #[test]
    fn test_plan_one_domain_writes_nothing() {
        let topology = topology(&[range(0..8), range(8..16)], &[]);

        // One domain allowed.
        assert_eq!(topology.plan(&set(8..16), Some(9), 4), None);

        // The second domain allows one core only.
        assert_eq!(topology.plan(&set(0..9), Some(8), 4), None);

        // A host with one domain.
        let single = super::tests::topology(&[range(0..16)], &[]);
        assert_eq!(single.plan(&set(0..16), Some(3), 8), None);

        // Private caches of one CPU each.
        let private = super::tests::topology(&[vec![0], vec![1], vec![2], vec![3]], &[]);
        assert_eq!(private.plan(&set(0..4), Some(0), 2), None);
    }

    #[test]
    fn test_plan_counts_smt_siblings_once() {
        // Two domains of four cores with two threads each: 4-7 and 12-15 are
        // the second threads of 0-3 and 8-11.
        let smt: Vec<_> = (0..4)
            .map(|cpu| (cpu + 4, cpu))
            .chain((8..12).map(|cpu| (cpu + 4, cpu)))
            .collect();
        let topology = topology(&[range(0..8), range(8..16)], &smt);
        let allowed = set(0..16);
        let low = set(0..8);
        let high = set(8..16);

        // Four workers fill the four cores of the caller's domain, and a home
        // includes both threads of every core.
        let homes = topology.plan(&allowed, Some(5), 4).unwrap();
        assert_eq!(blocks(&homes), [(4, low)]);

        // Eight workers fill two domains of four cores, not one domain of eight
        // threads.
        let homes = topology.plan(&allowed, Some(5), 8).unwrap();
        assert_eq!(blocks(&homes), [(4, low), (4, high)]);

        // A domain allowed only the two threads of one core is unusable.
        let allowed = set((0..8).chain([8, 12]));
        assert_eq!(topology.plan(&allowed, Some(0), 8), None);
    }

    #[test]
    fn test_plan_mask_narrower_than_a_domain() {
        let topology = topology(&[range(0..8), range(8..16), range(16..24)], &[]);

        // Homes are only the allowed CPUs of each domain.
        let allowed = set((4..8).chain(8..11));
        let homes = topology.plan(&allowed, Some(9), 6).unwrap();
        assert_eq!(blocks(&homes), [(3, set(8..11)), (3, set(4..8))]);
        let homes = topology.plan(&allowed, Some(9), 3).unwrap();
        assert_eq!(blocks(&homes), [(3, set(8..11))]);

        // An allowed CPU outside every domain disables homing.
        let allowed = set((0..16).chain([40]));
        assert_eq!(topology.plan(&allowed, Some(0), 4), None);
    }

    #[cfg_attr(miri, ignore)]
    #[test]
    fn test_widened_restores_on_unwind() {
        const TEST: &str = "test_widened_restores_on_unwind";
        let Some(start) = CpuSet::current() else {
            return skip(TEST, "the affinity mask is unreadable");
        };
        let cpu = start.cpus().next().unwrap();
        let placement = Placement {
            inherited: start,
            homes: Box::new([set([cpu]), set([cpu])]),
            entered: Default::default(),
        };

        // The mask is widened during the call and restored after, also when
        // the call unwinds.
        assert!(set([cpu]).apply());
        assert_eq!(placement.widened(CpuSet::current), Some(start));
        assert_eq!(CpuSet::current(), Some(set([cpu])));
        let result = catch_unwind(AssertUnwindSafe(|| {
            placement.widened(|| {
                assert_eq!(CpuSet::current(), Some(start));
                panic!("the call unwinds");
            })
        }));
        assert!(result.is_err());
        assert_eq!(CpuSet::current(), Some(set([cpu])));

        // A thread with the starting mask keeps it.
        assert!(start.apply());
        assert_eq!(placement.widened(CpuSet::current), Some(start));
        assert_eq!(CpuSet::current(), Some(start));
    }

    #[cfg_attr(miri, ignore)]
    #[test]
    fn test_refused_home_falls_back_to_the_starting_mask() {
        const TEST: &str = "test_refused_home_falls_back_to_the_starting_mask";
        let Some(start) = CpuSet::current() else {
            return skip(TEST, "the affinity mask is unreadable");
        };
        let rejected = CPU_SETSIZE - 1;
        if start.contains(rejected) {
            return skip(TEST, "the last CPU a mask can hold is allowed");
        }
        let cpu = start.cpus().next().unwrap();
        let placement = Placement {
            inherited: start,
            homes: Box::new([set([rejected]), set([rejected])]),
            entered: Default::default(),
        };

        // A refused pool worker takes the starting mask, not the one it had.
        assert!(set([cpu]).apply());
        assert!(!placement.enter(1));
        assert_eq!(CpuSet::current(), Some(start));

        // A refused worker zero gets no guard and keeps the starting mask.
        assert!(placement.enter_runner().is_none());
        assert_eq!(CpuSet::current(), Some(start));
    }
}
