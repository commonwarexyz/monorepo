//! Placement of pool workers and of the groups of the strategies a runner
//! builds in last-level cache domains.
//!
//! With [`Placement::Auto`] or [`Placement::Manual`], [`Planned::resolve`]
//! plans a runner's cores once, at start: the worker count, the default
//! strategy parallelism, each pool worker's home and the strategy groups
//! ([`plan_cores`], [`plan_manual`]), within any cgroup CPU quota. It keeps
//! the starting thread's mask, which the threads and strategy pools the
//! runtime creates start with ([`widened`]). [`Homes`] moves each worker to
//! its home, falling back to the starting mask, and restores it on worker
//! zero. [`Planned::resolve`] also builds a [`WorkerMap`] of which workers
//! share a domain, by which the pool prefers to wake a worker near the thread
//! that pushes work.
//! [`RayonPlan`] turns the strategy groups into a `commonware_parallel` plan
//! for each strategy the runner builds. A [`Charge`] records the plan in a
//! process-wide occupancy table until the runner's workers have joined, so
//! runners starting later prefer other domains. The module documentation of
//! [`crate::iouring`] describes the behavior users see.
//!
//! The host topology comes from `commonware_parallel`'s sysfs snapshot, the
//! same one its strategies place their groups by. Under Miri and Loom there is
//! none, and tests see only a topology they inject.

use super::sched::idle::MAX_WORKERS;
use commonware_parallel::placement::{Home, Plan};
use std::{
    cmp::Reverse,
    fmt,
    marker::PhantomData,
    num::NonZeroUsize,
    sync::atomic::{AtomicU64, Ordering},
};
use tracing::debug;

/// How the runner divides its allowed cores between its pool workers and the
/// strategies [`crate::Strategizer::strategy`] builds.
///
/// See [CPU Placement](crate::iouring#cpu-placement) for the full behavior.
#[derive(Clone, Debug, Default, PartialEq)]
pub enum Placement {
    /// The runner writes no CPU affinity mask: every runtime thread keeps the
    /// mask of the thread that creates it, the configured worker count applies,
    /// and each strategy places its workers as
    /// [`commonware_parallel::Rayon::new`] does, from the mask of the thread
    /// building it.
    #[default]
    Inherit,
    /// Plan the worker count, the default strategy parallelism and the homes of
    /// both from the physical cores the starting thread may use.
    Auto {
        /// The share of CPU time the application spends on pool workers, from 0
        /// to 1, which sets the worker count when
        /// [`crate::iouring::Config::with_worker_threads`] does not. Without
        /// it, the workers take half of the cores, rounded up, and at least
        /// four of them, or every core when there are fewer.
        runtime_share: Option<f32>,
        /// Where workers and strategy groups go.
        shape: Shape,
    },
    /// Explicit homes, in the starting thread's CPU numbering, applied as given
    /// whatever the cache topology. [`crate::Runner::start`] panics when the
    /// starting thread's mask cannot be read, when a home lists a CPU outside
    /// it, or when the kernel refuses a worker's home.
    Manual {
        /// Runs of pool workers in worker order, each a [`Home`]: a run's width
        /// is its worker count, and its CPUs are where those workers may run.
        /// The widths give the worker count.
        worker_homes: Vec<Home>,
        /// Strategy groups in group order: each group's width and the CPUs its
        /// workers may run on. The widths give the default strategy
        /// parallelism. Without groups, a strategy is one group on the starting
        /// thread's mask, of the cores the workers leave.
        strategy_groups: Vec<Home>,
    },
}

/// Where [`Placement::Auto`] puts workers and strategy groups among the
/// last-level cache domains the starting thread may use.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Shape {
    /// [`Shape::Packed`] while some domain can hold every worker, and
    /// otherwise [`Shape::Cells`].
    #[default]
    Auto,
    /// Workers fill the fewest domains that can hold them, preferring among
    /// equally few the domains with fewer workers of other runners and then
    /// the starting thread's domain, and strategy groups take the cores the
    /// workers leave, never in a domain the workers fill.
    Packed,
    /// Every usable domain takes workers in proportion to its cores, when that
    /// gives each at least four, and a strategy group of the cores its workers
    /// leave. Otherwise [`Shape::Packed`].
    Cells,
}

impl Placement {
    /// Panics unless the placement is well formed: a runtime share from 0 to 1,
    /// and manual homes listing CPUs a mask can hold, with 1 to
    /// [`MAX_WORKERS`] workers and strategy widths whose sum fits a `usize`.
    pub(crate) fn validate(&self) {
        match self {
            Self::Inherit => {}
            Self::Auto { runtime_share, .. } => {
                if let Some(share) = runtime_share {
                    assert!(
                        (0.0..=1.0).contains(share),
                        "runtime share ({share}) must be between 0 and 1"
                    );
                }
            }
            Self::Manual {
                worker_homes,
                strategy_groups,
            } => {
                for home in worker_homes.iter().chain(strategy_groups) {
                    assert!(
                        CpuSet::from_cpus(home.cpus().iter().copied())
                            .is_some_and(|set| !set.is_empty()),
                        "a manual home must list CPUs below {CPU_SETSIZE}: {:?}",
                        home.cpus()
                    );
                }
                let workers = worker_homes
                    .iter()
                    .try_fold(0usize, |sum, home| sum.checked_add(home.width().get()));
                assert!(
                    workers.is_some_and(|workers| workers <= MAX_WORKERS),
                    "manual worker homes must hold at most {MAX_WORKERS} workers"
                );
                assert!(
                    !worker_homes.is_empty(),
                    "manual worker homes must not be empty"
                );
                assert!(
                    strategy_groups
                        .iter()
                        .try_fold(0usize, |sum, home| sum.checked_add(home.width().get()))
                        .is_some(),
                    "manual strategy widths must fit a usize"
                );
            }
        }
    }

    /// The number of pool workers of manual homes.
    pub(crate) fn manual_workers(&self) -> Option<usize> {
        match self {
            Self::Manual { worker_homes, .. } => Some(
                worker_homes
                    .iter()
                    .fold(0usize, |sum, home| sum.saturating_add(home.width().get())),
            ),
            _ => None,
        }
    }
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
    pub(crate) fn cpus(&self) -> impl Iterator<Item = usize> + '_ {
        (0..CPU_SETSIZE).filter(|&cpu| self.contains(cpu))
    }

    /// Whether the set is empty.
    fn is_empty(&self) -> bool {
        self.cpus().next().is_none()
    }

    /// Whether every CPU of the set is in `other`.
    fn is_subset(&self, other: &Self) -> bool {
        self.cpus().all(|cpu| other.contains(cpu))
    }

    /// The CPUs in both sets.
    fn intersection(&self, other: &Self) -> Self {
        let mut both = Self::empty();
        for cpu in self.cpus().filter(|&cpu| other.contains(cpu)) {
            both.set(cpu);
        }
        both
    }

    /// The set of `cpus`, or `None` when one is at or past `CPU_SETSIZE`.
    fn from_cpus(cpus: impl IntoIterator<Item = usize>) -> Option<Self> {
        let mut set = Self::empty();
        for cpu in cpus {
            if cpu >= CPU_SETSIZE {
                return None;
            }
            set.set(cpu);
        }
        Some(set)
    }

    /// The set as a CPU list such as `0-7,16-23`.
    pub fn list(&self) -> String {
        let cpus: Vec<usize> = self.cpus().collect();
        let mut out = String::new();
        let mut start = 0;
        while start < cpus.len() {
            let mut end = start;
            while end + 1 < cpus.len() && cpus[end + 1] == cpus[end] + 1 {
                end += 1;
            }
            if !out.is_empty() {
                out.push(',');
            }
            if end == start {
                out.push_str(&cpus[start].to_string());
            } else {
                out.push_str(&format!("{}-{}", cpus[start], cpus[end]));
            }
            start = end + 1;
        }
        out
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

    /// Requests the set for the calling thread. Returns whether the kernel
    /// reported success. Either way the thread can end up on another mask: the
    /// kernel can narrow a write it accepts, as to the CPUs a cgroup allows,
    /// and a write it fails can still install a revised mask under a
    /// concurrent cpuset update. A caller that needs the mask reads it back.
    pub fn apply(&self) -> bool {
        cfg_if::cfg_if! {
            if #[cfg(test)] {
                let Some((set, fails)) = tests::written(*self) else {
                    return false;
                };
            } else {
                let (set, fails) = (*self, false);
            }
        }

        // SAFETY: pid 0 is the calling thread, and the set is a valid cpu_set_t
        // of CPU_SET_BYTES bytes.
        let written = unsafe { libc::sched_setaffinity(0, CPU_SET_BYTES, &set.0) == 0 };
        written && !fails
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
    #[cfg(test)]
    if let Some(cpu) = CPU.with(std::cell::Cell::get) {
        return Some(cpu);
    }

    // SAFETY: sched_getcpu takes no arguments and only returns a value (-1
    // on error).
    usize::try_from(unsafe { libc::sched_getcpu() }).ok()
}

/// Which pool workers share a cache domain, built once from the planned homes
/// when each home lies within one domain and the homes span at least two.
///
/// It only orders which idle worker a push into the global queue claims, and
/// never removes a worker from any set. It is used only while every worker is
/// known to run in its home's domain, as each samples its CPU after every
/// blocking wait: a refused home, or a sample outside the home's domain, sets
/// the worker's bit in `misplaced`, and a later sample inside clears it
/// again. A refused home keeps its bit, and no worker samples after one.
pub struct WorkerMap {
    /// For each worker, the idle-set bits of the workers homed in its domain,
    /// its own included.
    peers: Box<[u64]>,
    /// For each CPU below `CPU_SETSIZE`, the peers of the workers homed in the
    /// cache domain containing it, or zero outside every used domain.
    by_cpu: Box<[u64]>,
    /// One bit per worker whose home was refused or which last woke outside
    /// its home's domain. The map is used only while this is zero.
    misplaced: AtomicU64,
    /// One bit per worker whose home was refused at start, which keeps its
    /// `misplaced` bit.
    refused: AtomicU64,
}

impl WorkerMap {
    /// The map of workers homed at `homes`, in worker order, over the cache
    /// `domains`: workers whose homes lie in one domain are peers. Returns
    /// `None` when a home lies in no single domain, when the homes lie in fewer
    /// than two domains, or when there are more workers than idle-set bits.
    fn new(homes: &[CpuSet], domains: &[CpuSet]) -> Option<Self> {
        if homes.len() > u64::BITS as usize {
            return None;
        }
        let mut used: Vec<(CpuSet, u64)> = Vec::new();
        for (index, home) in homes.iter().enumerate() {
            let domain = *domains.iter().find(|domain| home.is_subset(domain))?;
            match used.iter_mut().find(|(mask, _)| *mask == domain) {
                Some((_, peers)) => *peers |= 1 << index,
                None => used.push((domain, 1 << index)),
            }
        }
        if used.len() < 2 {
            return None;
        }
        let mut peers = vec![0u64; homes.len()].into_boxed_slice();
        let mut by_cpu = vec![0u64; CPU_SETSIZE].into_boxed_slice();
        for &(domain, members) in &used {
            for (index, peers) in peers.iter_mut().enumerate() {
                if members & (1 << index) != 0 {
                    *peers = members;
                }
            }
            for cpu in domain.cpus() {
                by_cpu[cpu] |= members;
            }
        }
        Some(Self {
            peers,
            by_cpu,
            misplaced: AtomicU64::new(0),
            refused: AtomicU64::new(0),
        })
    }

    /// The workers homed in worker `index`'s domain, itself included.
    #[inline]
    pub fn peers(&self, index: u32) -> u64 {
        self.peers.get(index as usize).copied().unwrap_or(0)
    }

    /// The workers homed in the domain of `cpu`, or zero.
    #[inline]
    pub fn by_cpu(&self, cpu: usize) -> u64 {
        self.by_cpu.get(cpu).copied().unwrap_or(0)
    }

    /// The workers homed in the domain of the CPU the calling thread runs on,
    /// or zero when it is unknown or outside every used domain.
    #[inline]
    pub fn current(&self) -> u64 {
        // Loom replays executions, so every caller is in CPU one's domain.
        if cfg!(feature = "loom") {
            return self.by_cpu(1);
        }
        current_cpu().map_or(0, |cpu| self.by_cpu(cpu))
    }

    /// Whether every worker is known to run in its home's domain.
    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.misplaced.load(Ordering::Relaxed) == 0
    }

    /// Marks worker `index`'s home as refused, which disables the map for
    /// good.
    pub fn refuse(&self, index: u32) {
        let bit = 1u64.checked_shl(index).unwrap_or(0);
        self.refused.fetch_or(bit, Ordering::Relaxed);
        self.misplaced.fetch_or(bit, Ordering::Relaxed);
    }

    /// Records whether worker `index`, now on `cpu`, runs in its home's
    /// domain. Unknown CPUs and workers whose home was refused change nothing.
    /// Writes only when the worker's state changes.
    pub fn check(&self, index: u32, cpu: Option<usize>) {
        let Some(cpu) = cpu else {
            return;
        };
        let bit = 1u64.checked_shl(index).unwrap_or(0);
        if bit == 0 || self.refused.load(Ordering::Relaxed) & bit != 0 {
            return;
        }
        let away = self.by_cpu(cpu) & bit == 0;
        let marked = self.misplaced.load(Ordering::Relaxed) & bit != 0;
        if away && !marked {
            self.misplaced.fetch_or(bit, Ordering::Relaxed);
            debug!(
                worker = index,
                cpu, "pool worker left its home's cache domain"
            );
        } else if !away && marked {
            self.misplaced.fetch_and(!bit, Ordering::Relaxed);
            debug!(
                worker = index,
                cpu, "pool worker is back in its home's cache domain"
            );
        }
    }

    /// [`Self::check`] on the CPU the calling thread runs on. Does nothing
    /// once a home was refused, which disables the map for good, and under
    /// Loom, which has no CPUs.
    pub fn check_current(&self, index: u32) {
        if cfg!(feature = "loom") || self.refused.load(Ordering::Relaxed) != 0 {
            return;
        }
        self.check(index, current_cpu());
    }

    /// A map of fake homes: block `b` of `blocks` (sizes in worker order) is
    /// homed at CPU `b` alone, a domain of its own.
    #[cfg(test)]
    pub fn fake(blocks: &[usize]) -> Option<Self> {
        let domains: Vec<CpuSet> = (0..blocks.len()).map(|block| tests::set([block])).collect();
        let homes: Vec<CpuSet> = blocks
            .iter()
            .zip(&domains)
            .flat_map(|(&count, &domain)| std::iter::repeat_n(domain, count))
            .collect();
        Self::new(&homes, &domains)
    }
}

impl fmt::Debug for WorkerMap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let by_cpu: Vec<(usize, u64)> = self
            .by_cpu
            .iter()
            .enumerate()
            .filter(|&(_, &peers)| peers != 0)
            .map(|(cpu, &peers)| (cpu, peers))
            .collect();
        f.debug_struct("WorkerMap")
            .field("peers", &self.peers)
            .field("by_cpu", &by_cpu)
            .field("misplaced", &self.misplaced.load(Ordering::Relaxed))
            .finish()
    }
}

/// The host's last-level cache domains and SMT cores.
pub struct Topology {
    /// Each domain's CPUs, ordered by lowest CPU. Domains are disjoint.
    domains: Box<[CpuSet]>,
    /// The core of each CPU, as the lowest CPU among its SMT siblings, indexed
    /// by CPU. A CPU past the end is a core of its own.
    cores: Box<[usize]>,
}

/// A last-level cache domain in which a runner's mask allows at least two
/// cores.
#[derive(Clone, Copy, Debug)]
struct Usable {
    /// The domain's index in the topology.
    index: usize,
    /// The domain's lowest CPU, which names it in the occupancy table.
    key: usize,
    /// The domain's allowed CPUs.
    mask: CpuSet,
    /// The number of allowed cores.
    cores: usize,
}

impl Topology {
    /// The topology of disjoint `domains`, ordered by lowest CPU, with the
    /// core of each CPU.
    #[cfg_attr(all(not(test), any(miri, feature = "loom")), allow(dead_code))]
    fn new(domains: Vec<CpuSet>, cores: Vec<usize>) -> Self {
        Self {
            domains: domains.into_boxed_slice(),
            cores: cores.into_boxed_slice(),
        }
    }

    /// The topology `commonware_parallel` read from sysfs, or `None` when a
    /// domain names a CPU a mask cannot hold.
    #[cfg(not(any(test, miri, feature = "loom")))]
    fn from_host(host: commonware_parallel::placement::Host) -> Option<Self> {
        let domains = host
            .domains()
            .map(|cpus| CpuSet::from_cpus(cpus.iter().copied()))
            .collect::<Option<Vec<_>>>()?;
        let cores = (0..CPU_SETSIZE)
            .map(|cpu| host.core(cpu).min(CPU_SETSIZE - 1))
            .collect();
        (!domains.is_empty()).then(|| Self::new(domains, cores))
    }

    /// The number of distinct cores among the CPUs of `mask`.
    fn cores_in(&self, mask: &CpuSet) -> usize {
        let mut cores = CpuSet::empty();
        for cpu in mask.cpus() {
            cores.set(self.cores.get(cpu).copied().unwrap_or(cpu));
        }
        cores.cpus().count()
    }

    /// The domains in which `allowed` holds at least two cores, in domain
    /// order, or `None` when homing does not apply: an allowed CPU outside
    /// every domain, or fewer than two such domains.
    fn usable(&self, allowed: &CpuSet) -> Option<Vec<Usable>> {
        if allowed
            .cpus()
            .any(|cpu| !self.domains.iter().any(|domain| domain.contains(cpu)))
        {
            return None;
        }
        let usable: Vec<Usable> = self
            .domains
            .iter()
            .enumerate()
            .filter_map(|(index, domain)| {
                let mask = domain.intersection(allowed);
                let cores = self.cores_in(&mask);
                (cores >= 2).then(|| Usable {
                    index,
                    key: domain.cpus().next().unwrap_or(index),
                    mask,
                    cores,
                })
            })
            .collect();
        (usable.len() >= 2).then_some(usable)
    }

    /// The lowest CPU of the one domain holding every CPU of `mask`, which
    /// names the domain in the occupancy table, or `None` when the mask is
    /// empty, spans domains, or holds a CPU outside every domain.
    fn domain_of(&self, mask: &CpuSet) -> Option<usize> {
        let first = mask.cpus().next()?;
        let domain = self.domains.iter().find(|domain| domain.contains(first))?;
        mask.is_subset(domain)
            .then(|| domain.cpus().next())
            .flatten()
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

/// Splits `total` in proportion to `weights` by largest remainders, ties going
/// to the earlier weight. All of `total` goes to the first weight when the
/// weights sum to zero. `weights` must not be empty.
fn apportion(total: usize, weights: &[usize]) -> Vec<usize> {
    debug_assert!(!weights.is_empty(), "apportion needs at least one weight");

    // Sums and products of usizes fit a u128, so every share is exact.
    let sum: u128 = weights.iter().map(|&weight| weight as u128).sum();
    let mut shares = vec![0; weights.len()];
    if sum == 0 {
        shares[0] = total;
        return shares;
    }
    let mut remainders = Vec::with_capacity(weights.len());
    for (index, &weight) in weights.iter().enumerate() {
        let product = total as u128 * weight as u128;
        shares[index] = usize::try_from(product / sum).expect("a share is at most the total");
        remainders.push((Reverse(product % sum), index));
    }
    let short = total - shares.iter().sum::<usize>();
    remainders.sort_unstable();
    for &(_, index) in remainders.iter().take(short) {
        shares[index] += 1;
    }
    shares
}

/// What a runner asks of [`plan_cores`].
#[derive(Clone, Copy, Debug)]
pub struct Request {
    /// An explicit worker count.
    pub workers: Option<usize>,
    /// The share of CPU time spent on pool workers, between 0 and 1.
    pub share: Option<f32>,
    /// Where workers and strategy groups go.
    pub shape: Shape,
    /// The CPUs a cgroup quota lets the process use at once, if known.
    pub quota: Option<usize>,
}

impl Request {
    /// The worker count for `cores` usable cores: the explicit count, else
    /// the share of the cores, else half of them rounded up and at least four,
    /// within one and [`MAX_WORKERS`] and at most the cores.
    fn workers(&self, cores: usize) -> usize {
        if let Some(workers) = self.workers {
            return workers;
        }
        let cap = cores.clamp(1, MAX_WORKERS);
        let workers = self.share.map_or_else(
            || cores.div_ceil(2).max(cores.min(4)),
            |share| (cores as f64 * f64::from(share)).round() as usize,
        );
        workers.clamp(1, cap)
    }
}

/// A runner's plan for its cores.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CorePlan {
    /// Pool workers.
    pub workers: usize,
    /// The default strategy parallelism.
    pub parallelism: usize,
    /// Each pool worker's home, or `None` when no worker mask is written.
    pub homes: Option<Vec<CpuSet>>,
    /// The default strategy's groups in worker order: each group's width and
    /// home, `None` for no home.
    pub rayon: Vec<(usize, Option<CpuSet>)>,
    /// The pool and strategy workers planned in each domain, named by its
    /// lowest CPU, exact for any manual widths.
    pub charges: Vec<(usize, u128)>,
    /// The pool workers planned in each domain, named by its lowest CPU.
    pub worker_charges: Vec<(usize, u128)>,
}

impl CorePlan {
    /// A plan of `workers` and `parallelism` that writes no mask.
    fn unhomed(workers: usize, parallelism: usize) -> Self {
        Self {
            workers,
            parallelism,
            homes: None,
            rayon: vec![(parallelism, None)],
            charges: Vec::new(),
            worker_charges: Vec::new(),
        }
    }
}

impl fmt::Display for CorePlan {
    /// The plan in one line, with homes as runs of `<count>x<cpu list>` and
    /// `-` for no home.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut runs: Vec<(usize, CpuSet)> = Vec::new();
        for home in self.homes.iter().flatten() {
            match runs.last_mut() {
                Some((count, last)) if last == home => *count += 1,
                _ => runs.push((1, *home)),
            }
        }
        write!(f, "workers={} homes=[", self.workers)?;
        for (index, (count, home)) in runs.iter().enumerate() {
            let separator = if index == 0 { "" } else { " " };
            write!(f, "{separator}{count}x{}", home.list())?;
        }
        write!(f, "] parallelism={} groups=[", self.parallelism)?;
        for (index, (width, home)) in self.rayon.iter().enumerate() {
            let separator = if index == 0 { "" } else { " " };
            let home = home.as_ref().map_or_else(|| "-".to_string(), CpuSet::list);
            write!(f, "{separator}{width}x{home}")?;
        }
        write!(f, "]")
    }
}

/// The strategy workers left once `workers` of `cores` are taken, at least
/// one.
const fn residual(cores: usize, workers: usize) -> usize {
    let left = cores.saturating_sub(workers);
    if left == 0 { 1 } else { left }
}

/// The positions of the domains, with `cores` allowed cores each in
/// preference order, that packed workers use: the fewest that can hold
/// `workers`, and among equally few, the earliest in that order. Every domain
/// when even all of them cannot hold the workers.
fn compact(cores: &[usize], workers: usize) -> Vec<usize> {
    if cores.iter().sum::<usize>() <= workers {
        return (0..cores.len()).collect();
    }
    let largest_first = |cores: &[usize]| {
        let mut cores = cores.to_vec();
        cores.sort_unstable_by(|a, b| b.cmp(a));
        cores
    };
    let fewest = largest_first(cores)
        .iter()
        .scan(0, |held, &cores| {
            *held += cores;
            Some(*held)
        })
        .position(|held| held >= workers)
        .map_or(cores.len(), |position| position + 1);

    // Take each domain in order while the largest of the domains after it can
    // still hold the workers left in the slots left.
    let mut chosen = Vec::with_capacity(fewest);
    let mut need = workers;
    for (position, &held) in cores.iter().enumerate() {
        if chosen.len() == fewest {
            break;
        }
        let rest = need.saturating_sub(held);
        let slots = fewest - chosen.len() - 1;
        let room: usize = largest_first(&cores[position + 1..])
            .iter()
            .take(slots)
            .sum();
        if room >= rest {
            chosen.push(position);
            need = rest;
        }
    }
    chosen
}

/// Strategy groups over the `room` cores the workers leave in each domain,
/// taken in `order`: each domain with room for at least two of the
/// `parallelism` strategy workers left gets one group of up to its room, and
/// the strategy workers left over form one group without a home. A group never
/// has a home with fewer than two workers.
fn strategy_groups(
    room: &[usize],
    order: impl IntoIterator<Item = usize>,
    parallelism: usize,
) -> Vec<(usize, Option<usize>)> {
    let mut left = parallelism;
    let mut groups = Vec::new();
    for position in order {
        let width = left.min(room[position]);
        if width >= 2 {
            groups.push((width, Some(position)));
            left -= width;
        }
    }
    if left > 0 {
        groups.push((left, None));
    }
    groups
}

/// Plans a runner's cores for [`Placement::Auto`] from the starting thread's
/// `allowed` CPUs and the `caller` CPU it runs on, preferring domains with
/// fewer pool workers, then fewer planned workers in all, of other runners, as
/// `occupancy` reports them by key.
///
/// The plan has no homes and sizes itself by the allowed cores, or by
/// `fallback` cores when the mask is unknown, without a topology, a mask, or
/// two usable domains (see [`Topology::usable`]), and also when the request's
/// quota allows fewer CPUs than the usable cores, sizing itself by the quota.
/// Otherwise only usable domains count. They are ordered by occupancy, then
/// with the caller's first, then by allowed cores (most first), then by lowest
/// CPU, and:
///
/// - [`Shape::Cells`], and [`Shape::Auto`] when no domain can hold every
///   worker, split the workers between the domains in proportion to their
///   cores, when every domain gets at least four, and give each domain one
///   strategy group of the cores its workers leave.
/// - Otherwise workers fill the fewest domains that can hold them, the
///   earliest in that order among equally few (see [`compact`] and [`pack`]),
///   and strategy groups take the cores the workers leave, unused domains
///   first, never in a domain the workers fill.
///
/// Strategy workers beyond those cores, and any that would form a group of
/// fewer than two in a domain, form one group without a home. Every home is
/// every allowed CPU of its domain.
pub fn plan_cores(
    topology: Option<&Topology>,
    allowed: Option<&CpuSet>,
    caller: Option<usize>,
    request: Request,
    fallback: usize,
    occupancy: impl Fn(usize) -> (u128, u128),
) -> CorePlan {
    let usable = topology
        .zip(allowed)
        .and_then(|(topology, allowed)| topology.usable(allowed));
    let cores = match (&usable, topology, allowed) {
        (Some(usable), _, _) => usable.iter().map(|domain| domain.cores).sum(),
        (None, Some(topology), Some(allowed)) => topology.cores_in(allowed),
        (None, None, Some(allowed)) => allowed.cpus().count(),
        (None, _, None) => fallback,
    }
    .max(1);
    let budget = request.quota.map_or(cores, |quota| quota.clamp(1, cores));
    let Some(mut usable) = usable.filter(|_| budget == cores) else {
        let workers = request.workers(budget);
        let mut plan = CorePlan::unhomed(workers, residual(budget, workers));

        // A mask within one domain charges it with both pools, so later
        // runners spread elsewhere, though nothing is written.
        let key = topology
            .zip(allowed)
            .and_then(|(topology, allowed)| topology.domain_of(allowed));
        if let Some(key) = key {
            plan.charges = vec![(key, plan.workers as u128 + plan.parallelism as u128)];
            plan.worker_charges = vec![(key, plan.workers as u128)];
        }
        return plan;
    };
    let workers = request.workers(cores);
    let parallelism = residual(cores, workers);
    let first = caller.and_then(|cpu| {
        usable
            .iter()
            .find(|domain| domain.mask.contains(cpu))
            .map(|domain| domain.index)
    });
    usable.sort_by_key(|domain| {
        (
            occupancy(domain.key),
            Some(domain.index) != first,
            Reverse(domain.cores),
            domain.index,
        )
    });
    let weights: Vec<usize> = usable.iter().map(|domain| domain.cores).collect();

    // Each strategy group names its domain by position in the order, or none.
    // Automatic layouts use several worker homes only as cells.
    let fits_one = weights.iter().any(|&cores| cores >= workers);
    let try_cells = match request.shape {
        Shape::Cells => true,
        Shape::Auto => !fits_one,
        Shape::Packed => false,
    };
    let room = |blocks: &[usize]| -> Vec<usize> {
        weights
            .iter()
            .zip(blocks)
            .map(|(&cores, &block)| cores.saturating_sub(block))
            .collect()
    };
    let cells = try_cells
        .then(|| {
            let blocks = apportion(workers, &weights);
            blocks.iter().all(|&block| block >= 4).then(|| {
                // Each domain's strategy group takes the cores its workers
                // leave, so rounding never puts more workers than cores in one
                // domain while another has room.
                let groups = strategy_groups(&room(&blocks), 0..weights.len(), parallelism);
                (blocks, groups)
            })
        })
        .flatten();
    let (blocks, groups) = cells.unwrap_or_else(|| {
        let chosen = compact(&weights, workers);
        let chosen_cores: Vec<usize> = chosen.iter().map(|&position| weights[position]).collect();
        let mut blocks = vec![0; weights.len()];
        for (&position, block) in chosen.iter().zip(pack(&chosen_cores, workers)) {
            blocks[position] = block;
        }
        let mut order: Vec<usize> = (0..weights.len()).collect();
        order.sort_by_key(|&position| (blocks[position] > 0, position));
        let groups = strategy_groups(&room(&blocks), order, parallelism);
        (blocks, groups)
    });
    CorePlan {
        workers,
        parallelism,
        homes: Some(
            usable
                .iter()
                .zip(&blocks)
                .flat_map(|(domain, &count)| std::iter::repeat_n(domain.mask, count))
                .collect(),
        ),
        rayon: groups
            .iter()
            .map(|&(width, position)| (width, position.map(|position| usable[position].mask)))
            .collect(),
        charges: usable
            .iter()
            .enumerate()
            .zip(&blocks)
            .map(|((position, domain), &count)| {
                let rayon: usize = groups
                    .iter()
                    .filter(|&&(_, at)| at == Some(position))
                    .map(|&(width, _)| width)
                    .sum();
                (domain.key, (count + rayon) as u128)
            })
            .filter(|&(_, count)| count > 0)
            .collect(),
        worker_charges: usable
            .iter()
            .zip(&blocks)
            .filter(|&(_, &count)| count > 0)
            .map(|(domain, &count)| (domain.key, count as u128))
            .collect(),
    }
}

/// Plans a runner's cores for [`Placement::Manual`] from the starting thread's
/// `allowed` CPUs: the listed worker homes in order and the listed strategy
/// groups, or one strategy group without a home of the cores the workers leave
/// when none are listed. A home or group is charged to a domain only when every
/// CPU its workers may run on lies in that domain.
///
/// # Panics
///
/// Panics when a home lists no CPU, a CPU a mask cannot hold, or a CPU outside
/// `allowed`, or when `workers` is set and differs from the homes' worker
/// count.
pub fn plan_manual(
    topology: Option<&Topology>,
    allowed: &CpuSet,
    worker_homes: &[Home],
    strategy_groups: &[Home],
    workers: Option<usize>,
) -> CorePlan {
    let mask = |home: &Home| {
        let mask = CpuSet::from_cpus(home.cpus().iter().copied())
            .filter(|mask| !mask.is_empty())
            .unwrap_or_else(|| {
                panic!(
                    "a manual home must list CPUs below {CPU_SETSIZE}: {:?}",
                    home.cpus()
                )
            });
        assert!(
            mask.is_subset(allowed),
            "manual home {mask:?} must lie within the calling thread's mask {allowed:?}"
        );
        mask
    };
    let homes: Vec<CpuSet> = worker_homes
        .iter()
        .flat_map(|home| std::iter::repeat_n(mask(home), home.width().get()))
        .collect();
    if let Some(workers) = workers {
        assert_eq!(
            workers,
            homes.len(),
            "the worker count must match the manual worker homes"
        );
    }
    let cores = topology.map_or_else(
        || allowed.cpus().count(),
        |topology| topology.cores_in(allowed),
    );
    let rayon: Vec<(usize, Option<CpuSet>)> = if strategy_groups.is_empty() {
        vec![(residual(cores, homes.len()), None)]
    } else {
        strategy_groups
            .iter()
            .map(|home| (home.width().get(), Some(mask(home))))
            .collect()
    };

    // A group without a home runs on the starting thread's mask.
    let tally = |homed: &mut dyn Iterator<Item = (usize, Option<CpuSet>)>| {
        let mut charges: Vec<(usize, u128)> = Vec::new();
        for (count, home) in homed {
            let Some(key) =
                topology.and_then(|topology| topology.domain_of(&home.unwrap_or(*allowed)))
            else {
                continue;
            };
            match charges.iter_mut().find(|(other, _)| *other == key) {
                Some((_, total)) => *total += count as u128,
                None => charges.push((key, count as u128)),
            }
        }
        charges
    };
    let charges = tally(
        &mut homes
            .iter()
            .map(|home| (1, Some(*home)))
            .chain(rayon.iter().copied()),
    );
    let worker_charges = tally(&mut homes.iter().map(|home| (1, Some(*home))));
    CorePlan {
        workers: homes.len(),
        parallelism: rayon.iter().map(|(width, _)| width).sum(),
        homes: Some(homes),
        rayon,
        charges,
        worker_charges,
    }
}

/// The groups of the strategies a planned runner builds.
#[derive(Clone, Debug)]
pub struct RayonPlan {
    /// The default parallelism, which the groups' widths sum to.
    parallelism: NonZeroUsize,
    /// Each group's width and home, `None` for no home.
    groups: Vec<(usize, Option<CpuSet>)>,
    /// Whether the groups come from manual placement, whose masks apply
    /// whatever the cache topology.
    manual: bool,
}

impl RayonPlan {
    /// The plan of `groups`, whose widths sum to the default parallelism, at
    /// least one.
    pub fn new(groups: Vec<(usize, Option<CpuSet>)>, manual: bool) -> Self {
        let parallelism = groups.iter().map(|(width, _)| width).sum();
        Self {
            parallelism: NonZeroUsize::new(parallelism)
                .expect("a strategy plan must have a worker"),
            groups,
            manual,
        }
    }

    /// The default strategy parallelism.
    pub const fn parallelism(&self) -> NonZeroUsize {
        self.parallelism
    }

    /// The plan of a strategy of `parallelism` workers: the planned groups at
    /// the default parallelism, at their widths, so a manual group keeps its
    /// home even with one worker. Otherwise the widths are scaled in
    /// proportion, dropping groups scaled to nothing, and while a group with a
    /// home would get fewer than two workers, the narrowest such planned group
    /// (the last among equals) is dropped and the widths scaled again. A last
    /// group too narrow for a home loses it. A group without a home keeps the
    /// building thread's mask.
    pub fn plan(&self, parallelism: NonZeroUsize) -> Plan {
        let mut groups = self.groups.clone();
        let mut widths: Vec<usize> = groups.iter().map(|&(width, _)| width).collect();
        if parallelism != self.parallelism {
            loop {
                let weights: Vec<usize> = groups.iter().map(|&(width, _)| width).collect();
                widths = apportion(parallelism.get(), &weights);
                let narrow = groups
                    .iter()
                    .zip(&widths)
                    .enumerate()
                    .filter(|&(_, (&(_, home), &width))| home.is_some() && width < 2)
                    .min_by_key(|&(index, (&(planned, _), _))| (planned, Reverse(index)))
                    .map(|(index, _)| index);
                let Some(narrow) = narrow else {
                    break;
                };
                if groups.len() == 1 {
                    groups[0].1 = None;
                    break;
                }
                groups.remove(narrow);
            }
        }
        Plan::new(
            groups
                .iter()
                .zip(widths)
                .filter_map(|(&(_, home), width)| {
                    let width = NonZeroUsize::new(width)?;
                    let cpus: Vec<usize> =
                        home.map(|home| home.cpus().collect()).unwrap_or_default();
                    Some(Home::new(width, cpus))
                })
                .collect::<Vec<_>>(),
        )
        .with_forced_masks(self.manual)
    }
}

/// The planned pool and strategy workers of every running planned runner in
/// each domain, named by its lowest CPU. Only [`Placement::Auto`] and
/// [`Placement::Manual`] runners take part. Strategies are counted as planned,
/// whether or not they are built.
///
/// Each entry is an [`Occupancy`].
fn with_occupancy<R>(f: impl FnOnce(&mut Vec<Occupancy>) -> R) -> R {
    cfg_if::cfg_if! {
        if #[cfg(test)] {
            // Tests run in parallel threads of one process, so each sees its own table.
            std::thread_local! {
                static OCCUPANCY: std::cell::RefCell<Vec<Occupancy>> =
                    const { std::cell::RefCell::new(Vec::new()) };
            }
            OCCUPANCY.with(|table| f(&mut table.borrow_mut()))
        } else {
            static OCCUPANCY: commonware_utils::sync::Mutex<Vec<Occupancy>> =
                commonware_utils::sync::Mutex::new(Vec::new());
            f(&mut OCCUPANCY.lock())
        }
    }
}

/// A domain's key, its planned pool workers, and its planned pool and strategy
/// workers in all. Counts are u128, so the sums of any number of plans of
/// usize-wide counts stay exact and a release restores the table exactly.
pub type Occupancy = (usize, u128, u128);

/// The planned pool and strategy workers a running runner has homed in each
/// domain, released from the occupancy table when dropped.
pub struct Charge(Vec<Occupancy>);

impl Charge {
    /// Records the charges of `plan` in `table`.
    fn acquire(table: &mut Vec<Occupancy>, plan: &CorePlan) -> Self {
        let entries = plan
            .charges
            .iter()
            .map(|&(key, total)| {
                let workers = plan
                    .worker_charges
                    .iter()
                    .find(|&&(other, _)| other == key)
                    .map_or(0, |&(_, workers)| workers);
                (key, workers, total)
            })
            .collect();
        Self::acquire_entries(table, entries)
    }

    /// Records `(key, workers, total)` `entries` in `table`.
    fn acquire_entries(table: &mut Vec<Occupancy>, entries: Vec<Occupancy>) -> Self {
        for &(key, workers, total) in &entries {
            match table.iter_mut().find(|(other, _, _)| *other == key) {
                Some((_, held, all)) => {
                    *held += workers;
                    *all += total;
                }
                None => table.push((key, workers, total)),
            }
        }
        Self(entries)
    }

    /// The planned workers in all of running planned runners in each domain.
    #[cfg(test)]
    pub fn table() -> Vec<(usize, u128)> {
        with_occupancy(|table| table.iter().map(|&(key, _, total)| (key, total)).collect())
    }

    /// The pool workers and planned workers in all of running planned
    /// runners in each domain.
    pub fn occupied() -> Vec<Occupancy> {
        with_occupancy(|table| table.clone())
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        with_occupancy(|table| {
            for &(key, workers, total) in &self.0 {
                if let Some((_, held, all)) = table.iter_mut().find(|(other, _, _)| *other == key) {
                    *held -= workers;
                    *all -= total;
                }
            }
            table.retain(|&(_, _, total)| total > 0);
        });
    }
}

/// The pool workers and planned workers in all of domain `key` in `table`.
fn occupancy_of(table: &[Occupancy], key: usize) -> (u128, u128) {
    table
        .iter()
        .find(|(other, _, _)| *other == key)
        .map_or((0, 0), |&(_, workers, total)| (workers, total))
}

#[cfg(test)]
std::thread_local! {
    /// The topology a test injected for runners started on this thread.
    static INJECTED: std::cell::RefCell<Option<std::rc::Rc<Topology>>> =
        const { std::cell::RefCell::new(None) };

    /// A pool worker whose home runners started on this thread treat as
    /// refused, as a test requested.
    static REFUSED: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };

    /// The cgroup quota runners started on this thread see, as a test
    /// requested.
    static QUOTA: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };

    /// How many more affinity writes this thread makes before the kernel seems
    /// to refuse every later one, as a test requested.
    static WRITES: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };

    /// The CPUs to which the kernel seems to narrow this thread's affinity
    /// writes, as a test requested.
    static CLIP: std::cell::Cell<Option<CpuSet>> = const { std::cell::Cell::new(None) };

    /// Whether the kernel seems to report failure for this thread's affinity
    /// writes that it makes, as a test requested.
    static FAIL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };

    /// The CPU this thread reports running on, as a test requested.
    static CPU: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// The CPUs a cgroup quota lets the process use at once, from `reported`, the
/// value of [`std::thread::available_parallelism`], which is also capped by
/// the affinity mask. Tests see only a quota they inject.
#[allow(
    clippy::missing_const_for_fn,
    reason = "const only outside tests, which inject the quota"
)]
fn quota(reported: Option<usize>) -> Option<usize> {
    cfg_if::cfg_if! {
        if #[cfg(test)] {
            let _ = reported;
            QUOTA.with(std::cell::Cell::get)
        } else {
            reported
        }
    }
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
                .get_or_init(|| commonware_parallel::placement::host().and_then(Topology::from_host))
                .as_ref()
                .map(f)
        }
    }
}

/// A planned runner's resolved cores.
pub struct Planned {
    /// The plan.
    pub plan: CorePlan,
    /// The starting thread's mask, which strategies and dedicated and blocking
    /// threads start with, or `None` when it cannot be read.
    pub start: Option<CpuSet>,
    /// The pool workers' homes, or `None` when no worker mask is written.
    pub homes: Option<Homes>,
    /// Which workers share a cache domain, or `None` without a host topology,
    /// when the homes lie in fewer than two domains, or when a home spans two.
    pub map: Option<WorkerMap>,
    /// The strategy groups.
    pub rayon: RayonPlan,
    /// The runner's charges in the occupancy table, held until its workers
    /// have joined.
    pub charge: Charge,
}

impl Planned {
    /// Plans the cores of a runner started from the calling thread under
    /// `placement`, which must not be [`Placement::Inherit`], with an explicit
    /// worker count if `workers` is set. Planning and charging the occupancy
    /// table happen in one step, so runners starting together see each other.
    ///
    /// # Panics
    ///
    /// Panics on manual placement when the calling thread's mask cannot be
    /// read or a home does not fit it (see [`plan_manual`]).
    pub fn resolve(placement: &Placement, workers: Option<usize>) -> Self {
        let allowed = CpuSet::current();
        let caller = current_cpu();
        let reported = std::thread::available_parallelism()
            .ok()
            .map(NonZeroUsize::get);
        let fallback = reported.unwrap_or(1);
        let manual = matches!(placement, Placement::Manual { .. });
        assert!(
            !manual || allowed.is_some(),
            "manual placement needs the calling thread's CPU affinity mask, which cannot be read"
        );
        let (plan, charge) = with_occupancy(|table| {
            let plan = |topology: Option<&Topology>| match placement {
                Placement::Inherit => unreachable!("an inherited placement has no plan"),
                Placement::Auto {
                    runtime_share,
                    shape,
                } => plan_cores(
                    topology,
                    allowed.as_ref(),
                    caller,
                    Request {
                        workers,
                        share: *runtime_share,
                        shape: *shape,
                        quota: quota(reported),
                    },
                    fallback,
                    |key| occupancy_of(table, key),
                ),
                Placement::Manual {
                    worker_homes,
                    strategy_groups,
                } => plan_manual(
                    topology,
                    allowed
                        .as_ref()
                        .expect("a manual placement's mask was read"),
                    worker_homes,
                    strategy_groups,
                    workers,
                ),
            };
            let plan = with_topology(|topology| plan(Some(topology))).unwrap_or_else(|| plan(None));
            let charge = Charge::acquire(table, &plan);
            (plan, charge)
        });
        let homes = plan
            .homes
            .as_ref()
            .zip(allowed)
            .map(|(homes, allowed)| Homes::new(allowed, homes.clone()));
        let map = plan.homes.as_ref().and_then(|homes| {
            with_topology(|topology| WorkerMap::new(homes, &topology.domains)).flatten()
        });
        let rayon = RayonPlan::new(plan.rayon.clone(), manual);
        Self {
            plan,
            start: allowed,
            homes,
            map,
            rayon,
            charge,
        }
    }
}

/// The default strategy parallelism of an inherited placement with
/// `workers` pool workers: the cores of the calling thread's mask that they
/// leave, at least one.
pub fn inherited_parallelism(workers: usize) -> NonZeroUsize {
    let fallback = std::thread::available_parallelism().map_or(1, NonZeroUsize::get);
    let cores = CpuSet::current().as_ref().map_or(fallback, |allowed| {
        with_topology(|topology| topology.cores_in(allowed))
            .unwrap_or_else(|| allowed.cpus().count())
    });
    NonZeroUsize::new(residual(cores, workers)).expect("the residual is at least one")
}

/// How a pool worker's move to its home went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entry {
    /// The worker already ran on its home, so nothing was written.
    Stayed,
    /// The worker moved to its home.
    Moved,
    /// The kernel refused the home, or the mask read back after the move was
    /// not within it, so the worker took the starting mask.
    Refused,
}

/// The homes of a runner's pool workers and the starting thread's mask.
pub struct Homes {
    /// The starting thread's mask, which a refused worker takes and worker
    /// zero gets back.
    inherited: CpuSet,
    /// The home of each pool worker, by index.
    homes: Box<[CpuSet]>,
    /// A worker whose home is treated as refused, as a test requested.
    #[cfg(test)]
    refused: Option<usize>,
    /// The mask each pool worker read after homing itself, with its index.
    #[cfg(test)]
    pub entered: commonware_utils::sync::Mutex<Vec<(usize, Option<CpuSet>)>>,
}

impl Homes {
    /// The `homes` of pool workers started from a thread with mask `inherited`,
    /// in worker order.
    pub fn new(inherited: CpuSet, homes: Vec<CpuSet>) -> Self {
        Self {
            inherited,
            homes: homes.into_boxed_slice(),
            #[cfg(test)]
            refused: REFUSED.with(std::cell::Cell::get),
            #[cfg(test)]
            entered: Default::default(),
        }
    }

    /// The starting thread's mask.
    #[cfg(test)]
    pub const fn inherited(&self) -> CpuSet {
        self.inherited
    }

    /// The home of pool worker `index`.
    #[cfg(test)]
    pub fn home(&self, index: usize) -> CpuSet {
        self.homes[index]
    }

    /// The homes, in worker order.
    #[cfg(test)]
    pub fn homes(&self) -> &[CpuSet] {
        &self.homes
    }

    /// Moves the calling thread, pool worker `index`, to its home and reads
    /// its mask back to verify the move. A thread already on its home is left
    /// as it is. A refused or unverified move requests the starting mask
    /// instead, so a refused worker does not keep the mask of the thread that
    /// started it.
    pub fn enter(&self, index: usize) -> Entry {
        let home = self.homes[index];
        #[cfg(test)]
        let forced = self.refused == Some(index);
        #[cfg(not(test))]
        let forced = false;
        let entry = if forced {
            Entry::Refused
        } else if CpuSet::current() == Some(home) {
            Entry::Stayed
        } else if home.apply()
            && CpuSet::current().is_some_and(|now| !now.is_empty() && now.is_subset(&home))
        {
            Entry::Moved
        } else {
            Entry::Refused
        };
        if entry == Entry::Refused {
            self.inherited.apply();
        }
        #[cfg(test)]
        self.entered.lock().push((index, CpuSet::current()));
        entry
    }

    /// Checks that the calling thread, pool worker `index`, still runs within
    /// its home, as after a write that returned it there. A thread that does
    /// not, or whose mask cannot be read, requests the starting mask, as a
    /// refused [`Self::enter`] does.
    pub fn verify(&self, index: usize) -> Entry {
        let home = self.homes[index];
        if CpuSet::current().is_some_and(|now| !now.is_empty() && now.is_subset(&home)) {
            return Entry::Stayed;
        }
        self.inherited.apply();
        Entry::Refused
    }

    /// Moves the runner's thread to worker zero's home. Returns whether the
    /// home holds, with a guard that restores the starting mask when dropped,
    /// including on unwind, when the thread moved.
    pub fn enter_runner(&self) -> (bool, Option<Restore>) {
        match self.enter(0) {
            Entry::Stayed => (true, None),
            Entry::Moved => (true, Some(Restore::new(self.inherited))),
            Entry::Refused => (false, None),
        }
    }
}

/// Whether a strategy of `plan` built by a thread with mask `mask` gets the
/// CPUs its groups ask for: always when the plan does not force its masks, as
/// automatic plans' groups adapt to the builder's mask, and otherwise only when
/// every group's CPUs lie within it, since a strategy narrows each group to the
/// builder's mask.
pub fn honored_by(plan: &Plan, mask: Option<CpuSet>) -> bool {
    !plan.forced_masks()
        || plan.homes().iter().all(|home| {
            home.cpus().is_empty()
                || mask.is_some_and(|mask| home.cpus().iter().all(|&cpu| mask.contains(cpu)))
        })
}

/// Runs `f`, which creates threads, under the mask `start`, and then requests
/// the calling thread's own mask back, including on unwind, when the mask read
/// back after the write differs from it, whether the kernel reported success
/// or not. Makes no write when the thread already has that mask or its mask
/// cannot be read. `f` learns whether the thread runs on `start`, as read back
/// after the write: not when its mask cannot be read, or when the kernel
/// refuses the write or installs another mask.
pub fn widened<R>(start: CpuSet, f: impl FnOnce(bool) -> R) -> R {
    let Some(current) = CpuSet::current() else {
        return f(false);
    };
    if current == start {
        return f(true);
    }
    start.apply();
    let now = CpuSet::current();
    let restore = (now != Some(current)).then(|| Restore::new(current));
    let output = f(now == Some(start));
    drop(restore);
    output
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
        if CpuSet::current() != Some(self.0) {
            self.0.apply();
        }
    }
}

#[cfg(test)]
#[commonware_macros::test_group("miri")]
pub mod tests {
    use super::*;
    use commonware_utils::NZUsize;
    use std::panic::{AssertUnwindSafe, catch_unwind};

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
        let max_cpu = domains
            .iter()
            .flatten()
            .chain(smt.iter().map(|(cpu, _)| cpu))
            .copied()
            .max()
            .unwrap_or(0);
        let mut cores: Vec<usize> = (0..=max_cpu).collect();
        for &(cpu, core) in smt {
            cores[cpu] = core;
        }
        let mut domains: Vec<CpuSet> = domains
            .iter()
            .map(|domain| set(domain.iter().copied()))
            .collect();
        domains.sort_by_key(|domain| domain.cpus().next());
        Topology::new(domains, cores)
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
        INJECTED.with(|injected| *injected.borrow_mut() = Some(std::rc::Rc::new(topology)));
        Injected
    }

    /// Treats worker `index`'s home as refused for runners started on this
    /// thread until the guard drops.
    pub fn refuse(index: usize) -> impl Drop {
        struct Refused;
        impl Drop for Refused {
            fn drop(&mut self) {
                REFUSED.with(|refused| refused.set(None));
            }
        }
        REFUSED.with(|refused| refused.set(Some(index)));
        Refused
    }

    /// Makes the kernel seem to refuse every affinity write of the calling
    /// thread after the next `allowed`, until the guard drops.
    pub fn deny_after(allowed: u32) -> impl Drop {
        struct Writes;
        impl Drop for Writes {
            fn drop(&mut self) {
                WRITES.with(|writes| writes.set(None));
            }
        }
        WRITES.with(|writes| writes.set(Some(allowed)));
        Writes
    }

    /// Makes the kernel seem to accept every affinity write of the calling
    /// thread but narrow it to `mask`, until the guard drops. A write with no
    /// CPU in `mask` is refused.
    pub fn clip_to(mask: CpuSet) -> impl Drop {
        struct Clipped;
        impl Drop for Clipped {
            fn drop(&mut self) {
                CLIP.with(|clip| clip.set(None));
            }
        }
        CLIP.with(|clip| clip.set(Some(mask)));
        Clipped
    }

    /// Makes the kernel seem to report failure for every affinity write of the
    /// calling thread that it makes, as when a concurrent cpuset update revises
    /// the mask it installs, until the guard drops.
    pub fn fail_writes() -> impl Drop {
        struct Failing;
        impl Drop for Failing {
            fn drop(&mut self) {
                FAIL.with(|fail| fail.set(false));
            }
        }
        FAIL.with(|fail| fail.set(true));
        Failing
    }

    /// The mask that the calling thread's affinity write of `set`, about to
    /// happen, writes, `set` narrowed as a test requested, and whether the
    /// kernel then seems to report failure, or `None` when it seems to refuse
    /// the write. Counts the write.
    pub(super) fn written(set: CpuSet) -> Option<(CpuSet, bool)> {
        if denied() {
            return None;
        }
        let set = CLIP
            .with(|clip| clip.get())
            .map_or(set, |clip| set.intersection(&clip));
        Some((set, FAIL.with(|fail| fail.get())))
    }

    /// Whether the kernel seems to refuse the calling thread's affinity write
    /// that is about to happen, counting it.
    fn denied() -> bool {
        WRITES.with(|writes| match writes.get() {
            Some(0) => true,
            Some(left) => {
                writes.set(Some(left - 1));
                false
            }
            None => false,
        })
    }

    /// Makes runners started on this thread see a cgroup quota of `cpus` until
    /// the guard drops.
    pub fn quota(cpus: usize) -> impl Drop {
        struct Quota;
        impl Drop for Quota {
            fn drop(&mut self) {
                QUOTA.with(|quota| quota.set(None));
            }
        }
        QUOTA.with(|quota| quota.set(Some(cpus)));
        Quota
    }

    /// Makes the calling thread report running on `cpu` until the guard drops.
    pub fn on_cpu(cpu: usize) -> impl Drop {
        struct Cpu;
        impl Drop for Cpu {
            fn drop(&mut self) {
                CPU.with(|reported| reported.set(None));
            }
        }
        CPU.with(|reported| reported.set(Some(cpu)));
        Cpu
    }

    /// The calling thread's kernel thread id.
    pub fn thread_id() -> libc::pid_t {
        // SAFETY: gettid takes no arguments and cannot fail.
        unsafe { libc::gettid() }
    }

    /// The affinity mask of thread `thread`, a kernel thread id, or `None`
    /// when the kernel refuses the query.
    pub fn mask_of(thread: libc::pid_t) -> Option<CpuSet> {
        let mut mask = CpuSet::empty();

        // SAFETY: the set is a valid cpu_set_t of CPU_SET_BYTES bytes, and the
        // kernel rejects a thread id that names no thread.
        (unsafe { libc::sched_getaffinity(thread, CPU_SET_BYTES, &mut mask.0) } == 0)
            .then_some(mask)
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
    fn test_apportion() {
        assert_eq!(apportion(8, &[8, 8]), [4, 4]);
        assert_eq!(apportion(7, &[8, 8]), [4, 3]);
        assert_eq!(apportion(6, &[8, 4]), [4, 2]);
        assert_eq!(apportion(5, &[1, 1, 1]), [2, 2, 1]);
        assert_eq!(apportion(1, &[4, 4]), [1, 0]);
        assert_eq!(apportion(3, &[0, 0]), [3, 0]);
        assert_eq!(apportion(12, &[8, 4]).iter().sum::<usize>(), 12);

        // Weights whose products overflow a usize still split exactly.
        assert_eq!(apportion(8, &[usize::MAX / 2, 1]), [8, 0]);
        assert_eq!(apportion(8, &[usize::MAX, usize::MAX]), [4, 4]);
    }

    /// An automatic request without an explicit worker count.
    const fn auto(share: Option<f32>, shape: Shape) -> Request {
        Request {
            workers: None,
            share,
            shape,
            quota: None,
        }
    }

    /// Two eight-core domains, A at 16-23 and B at 24-31, as on the
    /// validation host.
    fn two_domains() -> (Topology, CpuSet, CpuSet) {
        (
            topology(&[range(16..24), range(24..32)], &[]),
            set(16..24),
            set(24..32),
        )
    }

    /// Without a hint, sixteen cores in two domains give eight workers packed
    /// in the caller's domain and an eight-wide strategy group on the whole
    /// other domain, never in the domain the workers fill.
    #[test]
    fn test_planner_packs_workers_and_homes_rayon_elsewhere() {
        let (topology, a, b) = two_domains();
        let allowed = set(16..32);
        for shape in [Shape::Auto, Shape::Packed] {
            let plan = plan_cores(
                Some(&topology),
                Some(&allowed),
                Some(18),
                auto(None, shape),
                1,
                |_| (0, 0),
            );
            assert_eq!((plan.workers, plan.parallelism), (8, 8));
            assert_eq!(blocks(plan.homes.as_ref().unwrap()), [(8, a)]);
            assert_eq!(plan.rayon, [(8, Some(b))]);
            assert_eq!(plan.charges, [(16, 8), (24, 8)]);
        }

        // The caller's domain goes first.
        let plan = plan_cores(
            Some(&topology),
            Some(&allowed),
            Some(30),
            auto(None, Shape::Packed),
            1,
            |_| (0, 0),
        );
        assert_eq!(blocks(plan.homes.as_ref().unwrap()), [(8, b)]);
        assert_eq!(plan.rayon, [(8, Some(a))]);

        // A runtime share sizes the split. At a quarter, four workers leave
        // their domain's other cores and the whole other domain to the
        // strategy, unused domain first. At three quarters, the strategy takes
        // the cores the workers leave in the second domain.
        let plan = plan_cores(
            Some(&topology),
            Some(&allowed),
            Some(18),
            auto(Some(0.25), Shape::Packed),
            1,
            |_| (0, 0),
        );
        assert_eq!((plan.workers, plan.parallelism), (4, 12));
        assert_eq!(blocks(plan.homes.as_ref().unwrap()), [(4, a)]);
        assert_eq!(plan.rayon, [(8, Some(b)), (4, Some(a))]);
        let plan = plan_cores(
            Some(&topology),
            Some(&allowed),
            Some(18),
            auto(Some(0.75), Shape::Packed),
            1,
            |_| (0, 0),
        );
        assert_eq!((plan.workers, plan.parallelism), (12, 4));
        assert_eq!(blocks(plan.homes.as_ref().unwrap()), [(8, a), (4, b)]);
        assert_eq!(plan.rayon, [(4, Some(b))]);
        assert_eq!(plan.charges, [(16, 8), (24, 8)]);

        // Left to choose, a share that needs both domains splits them as cells
        // instead.
        let plan = plan_cores(
            Some(&topology),
            Some(&allowed),
            Some(18),
            auto(Some(0.75), Shape::Auto),
            1,
            |_| (0, 0),
        );
        assert_eq!((plan.workers, plan.parallelism), (12, 4));
        assert_eq!(blocks(plan.homes.as_ref().unwrap()), [(6, a), (6, b)]);
        assert_eq!(plan.rayon, [(2, Some(a)), (2, Some(b))]);

        // Workers on every core leave one unhomed strategy worker.
        let request = Request {
            workers: Some(16),
            share: None,
            shape: Shape::Packed,
            quota: None,
        };
        let plan = plan_cores(
            Some(&topology),
            Some(&allowed),
            Some(18),
            request,
            1,
            |_| (0, 0),
        );
        assert_eq!((plan.workers, plan.parallelism), (16, 1));
        assert_eq!(plan.rayon, [(1, None)]);
    }

    /// Cells split every domain in the plan's ratio, here four workers and a
    /// four-wide strategy group per domain, and fall back to packing when a
    /// domain would get fewer than four workers.
    #[test]
    fn test_planner_cells_split_every_domain() {
        let (topology, a, b) = two_domains();
        let allowed = set(16..32);
        let plan = plan_cores(
            Some(&topology),
            Some(&allowed),
            Some(27),
            auto(None, Shape::Cells),
            1,
            |_| (0, 0),
        );
        assert_eq!((plan.workers, plan.parallelism), (8, 8));
        assert_eq!(blocks(plan.homes.as_ref().unwrap()), [(4, b), (4, a)]);
        assert_eq!(plan.rayon, [(4, Some(b)), (4, Some(a))]);
        assert_eq!(plan.charges, [(24, 8), (16, 8)]);

        // A quarter share would give each domain two workers, so the workers
        // pack instead.
        let plan = plan_cores(
            Some(&topology),
            Some(&allowed),
            Some(27),
            auto(Some(0.25), Shape::Cells),
            1,
            |_| (0, 0),
        );
        assert_eq!(blocks(plan.homes.as_ref().unwrap()), [(4, b)]);
        assert_eq!(plan.rayon, [(8, Some(a)), (4, Some(b))]);

        // Four domains of eight cores: four workers and four strategy workers
        // in each.
        let four = self::topology(
            &[range(0..8), range(8..16), range(16..24), range(24..32)],
            &[],
        );
        let plan = plan_cores(
            Some(&four),
            Some(&set(0..32)),
            Some(3),
            auto(None, Shape::Cells),
            1,
            |_| (0, 0),
        );
        assert_eq!((plan.workers, plan.parallelism), (16, 16));
        let homes = blocks(plan.homes.as_ref().unwrap());
        assert_eq!(
            homes.iter().map(|&(count, _)| count).collect::<Vec<_>>(),
            [4, 4, 4, 4]
        );
        assert!(
            plan.rayon
                .iter()
                .all(|&(width, home)| width == 4 && home.is_some())
        );

        // Two nine-core domains split nine workers 5 + 4, and each domain's
        // strategy group takes the cores its workers leave, so neither domain
        // holds more workers than cores.
        let odd = self::topology(&[range(0..9), range(9..18)], &[]);
        let plan = plan_cores(
            Some(&odd),
            Some(&set(0..18)),
            Some(0),
            auto(None, Shape::Cells),
            1,
            |_| (0, 0),
        );
        assert_eq!((plan.workers, plan.parallelism), (9, 9));
        assert_eq!(
            blocks(plan.homes.as_ref().unwrap()),
            [(5, set(0..9)), (4, set(9..18))]
        );
        assert_eq!(plan.rayon, [(4, Some(set(0..9))), (5, Some(set(9..18)))]);
        assert_eq!(plan.charges, [(0, 9), (9, 9)]);

        // Workers on every core leave one unhomed strategy worker.
        let request = Request {
            workers: Some(18),
            share: None,
            shape: Shape::Cells,
            quota: None,
        };
        let plan = plan_cores(Some(&odd), Some(&set(0..18)), Some(0), request, 1, |_| {
            (0, 0)
        });
        assert_eq!(blocks(plan.homes.as_ref().unwrap()).len(), 2);
        assert_eq!(plan.rayon, [(1, None)]);
    }

    /// A mask within one domain writes no mask and keeps one unhomed strategy
    /// group, as does a host without topology.
    #[test]
    fn test_planner_one_domain_writes_nothing() {
        let (topology, _, _) = two_domains();
        for shape in [Shape::Auto, Shape::Packed, Shape::Cells] {
            let plan = plan_cores(
                Some(&topology),
                Some(&set(24..32)),
                Some(26),
                auto(None, shape),
                1,
                |_| (0, 0),
            );
            assert!(plan.homes.is_none());
            assert_eq!((plan.workers, plan.parallelism), (4, 4));
            assert_eq!(plan.rayon, [(4, None)]);

            // The domain is charged with both pools, though nothing is written.
            assert_eq!(plan.charges, [(24, 8)]);
        }

        // A second domain with one allowed core is not usable.
        let plan = plan_cores(
            Some(&topology),
            Some(&set(23..32)),
            Some(26),
            auto(None, Shape::Packed),
            1,
            |_| (0, 0),
        );
        assert!(plan.homes.is_none());
        assert!(plan.charges.is_empty());

        // Without topology, the allowed CPUs count, and without a mask, the
        // fallback.
        assert_eq!(
            plan_cores(
                None,
                Some(&set(0..6)),
                None,
                auto(None, Shape::Auto),
                1,
                |_| (0, 0)
            ),
            CorePlan::unhomed(4, 2)
        );
        assert_eq!(
            plan_cores(None, None, None, auto(None, Shape::Auto), 3, |_| (0, 0)),
            CorePlan::unhomed(3, 1)
        );
    }

    /// Without a hint, the runner takes half of the cores rounded up, at
    /// least four, and never more than the cores.
    #[test]
    fn test_planner_worker_count() {
        let count = |cores, share| auto(share, Shape::Auto).workers(cores);
        assert_eq!(count(16, None), 8);
        assert_eq!(count(32, None), 16);
        assert_eq!(count(9, None), 5);
        assert_eq!(count(6, None), 4);
        assert_eq!(count(3, None), 3);
        assert_eq!(count(1, None), 1);
        assert_eq!(count(16, Some(0.25)), 4);
        assert_eq!(count(8, Some(0.25)), 2);
        assert_eq!(count(16, Some(0.0)), 1);
        assert_eq!(count(16, Some(1.0)), 16);
        assert_eq!(count(256, None), MAX_WORKERS);
    }

    /// Cores count once whatever their SMT threads, a home holds every allowed
    /// thread of its domain, a domain allowed one core is not usable, and a
    /// mask narrower than a domain homes only its allowed CPUs.
    #[test]
    fn test_planner_counts_cores_and_allowed_cpus() {
        // Two domains of four cores with two threads each: 4-7 and 12-15 are
        // the second threads of 0-3 and 8-11.
        let smt: Vec<_> = (0..4)
            .map(|cpu| (cpu + 4, cpu))
            .chain((8..12).map(|cpu| (cpu + 4, cpu)))
            .collect();
        let topology = topology(&[range(0..8), range(8..16)], &smt);
        let plan = plan_cores(
            Some(&topology),
            Some(&set(0..16)),
            Some(5),
            auto(None, Shape::Packed),
            1,
            |_| (0, 0),
        );
        assert_eq!((plan.workers, plan.parallelism), (4, 4));
        assert_eq!(blocks(plan.homes.as_ref().unwrap()), [(4, set(0..8))]);
        assert_eq!(plan.rayon, [(4, Some(set(8..16)))]);

        // The two threads of one core leave the second domain unusable.
        let allowed = set((0..8).chain([8, 12]));
        let plan = plan_cores(
            Some(&topology),
            Some(&allowed),
            Some(5),
            auto(None, Shape::Packed),
            1,
            |_| (0, 0),
        );
        assert!(plan.homes.is_none());
        assert_eq!((plan.workers, plan.parallelism), (4, 1));

        // Homes are only the allowed CPUs of each domain.
        let three = self::topology(&[range(0..8), range(8..16), range(16..24)], &[]);
        let allowed = set((4..8).chain(8..11));
        let request = Request {
            workers: Some(3),
            share: None,
            shape: Shape::Packed,
            quota: None,
        };
        let plan = plan_cores(Some(&three), Some(&allowed), Some(9), request, 1, |_| {
            (0, 0)
        });
        assert_eq!(blocks(plan.homes.as_ref().unwrap()), [(3, set(8..11))]);
        assert_eq!(plan.rayon, [(4, Some(set(4..8)))]);

        // An allowed CPU outside every domain disables homing.
        let allowed = set((0..16).chain([40]));
        let plan = plan_cores(Some(&three), Some(&allowed), Some(0), request, 1, |_| {
            (0, 0)
        });
        assert!(plan.homes.is_none());
    }

    /// Packed workers fill the fewest domains that can hold them, even when
    /// the caller's domain is too small: with domains 0-7 and 8-15 and a mask
    /// of 4-15, six workers go to 8-15 from either domain, and the strategy
    /// takes 4-7 and the two cores left in 8-15.
    #[test]
    fn test_packed_prefers_one_domain_that_fits() {
        let topology = topology(&[range(0..8), range(8..16)], &[]);
        let allowed = set(4..16);
        for caller in [5, 9] {
            for shape in [Shape::Packed, Shape::Auto] {
                let plan = plan_cores(
                    Some(&topology),
                    Some(&allowed),
                    Some(caller),
                    auto(None, shape),
                    1,
                    |_| (0, 0),
                );
                assert_eq!((plan.workers, plan.parallelism), (6, 6));
                assert_eq!(blocks(plan.homes.as_ref().unwrap()), [(6, set(8..16))]);
                assert_eq!(plan.rayon, [(4, Some(set(4..8))), (2, Some(set(8..16)))]);
            }
        }

        // The fewest domains, then the earliest in preference order.
        assert_eq!(compact(&[4, 12], 8), [1]);
        assert_eq!(compact(&[4, 12, 12], 8), [1]);
        assert_eq!(compact(&[4, 6, 6], 10), [0, 1]);
        assert_eq!(compact(&[4, 6, 6], 12), [1, 2]);
        assert_eq!(compact(&[2, 2], 9), [0, 1]);
    }

    /// The positions, in order, of the fewest `cores` that can hold `workers`,
    /// the lexicographically earliest among equally few, or every position
    /// when none can: what [`compact`] must choose, by brute force.
    fn earliest_fewest(cores: &[usize], workers: usize) -> Vec<usize> {
        let count = cores.len();
        let feasible: Vec<Vec<usize>> = (1u32..1 << count)
            .map(|subset| {
                (0..count)
                    .filter(|&position| subset & (1 << position) != 0)
                    .collect::<Vec<usize>>()
            })
            .filter(|positions| {
                positions
                    .iter()
                    .map(|&position| cores[position])
                    .sum::<usize>()
                    >= workers
            })
            .collect();
        let Some(fewest) = feasible.iter().map(Vec::len).min() else {
            return (0..count).collect();
        };
        feasible
            .into_iter()
            .filter(|positions| positions.len() == fewest)
            .min()
            .unwrap()
    }

    /// Over every ordered vector of one to four domains of one to four cores
    /// and every worker count up to one past their sum, compact chooses the
    /// earliest of the fewest domains that can hold the workers.
    #[cfg_attr(miri, ignore)]
    #[test]
    fn test_compact_chooses_the_earliest_fewest_domains() {
        for count in 1..=4u32 {
            for code in 0..4usize.pow(count) {
                let cores: Vec<usize> = (0..count)
                    .map(|digit| code / 4usize.pow(digit) % 4 + 1)
                    .collect();
                for workers in 1..=cores.iter().sum::<usize>() + 1 {
                    assert_eq!(
                        compact(&cores, workers),
                        earliest_fewest(&cores, workers),
                        "{workers} workers over {cores:?}"
                    );
                }
            }
        }
    }

    /// Over every mask of three domains of two, three and four CPUs, a caller
    /// in each usable domain, and every worker count up to the usable cores,
    /// packed workers use the earliest of the fewest domains that can hold
    /// them in preference order (the caller's domain, then the most cores,
    /// then the lowest CPU), never more workers than cores in a domain, and
    /// strategy groups with a home have at least two workers in a domain with
    /// room for them.
    #[cfg_attr(miri, ignore)]
    #[test]
    fn test_packed_uses_the_earliest_fewest_domains() {
        let topology = topology(&[range(0..2), range(2..5), range(5..9)], &[]);
        for bits in 1u32..1 << 9 {
            let allowed = set((0..9).filter(|cpu| bits & (1 << cpu) != 0));
            let Some(usable) = topology.usable(&allowed) else {
                continue;
            };
            let total: usize = usable.iter().map(|domain| domain.cores).sum();
            for caller in &usable {
                let mut order = usable.clone();
                order.sort_by_key(|domain| {
                    (
                        domain.index != caller.index,
                        Reverse(domain.cores),
                        domain.index,
                    )
                });
                let cores: Vec<usize> = order.iter().map(|domain| domain.cores).collect();
                for workers in 1..=total {
                    let request = Request {
                        workers: Some(workers),
                        share: None,
                        shape: Shape::Packed,
                        quota: None,
                    };
                    let first = caller.mask.cpus().next();
                    let plan =
                        plan_cores(Some(&topology), Some(&allowed), first, request, 1, |_| {
                            (0, 0)
                        });
                    let homes = blocks(plan.homes.as_ref().unwrap());
                    let expected: Vec<CpuSet> = earliest_fewest(&cores, workers)
                        .into_iter()
                        .map(|position| order[position].mask)
                        .collect();
                    let used: Vec<CpuSet> = homes.iter().map(|&(_, home)| home).collect();
                    let case = format!("mask {allowed:?}, caller {first:?}, {workers} workers");
                    assert_eq!(used, expected, "{case}");
                    for domain in &usable {
                        let held = homes
                            .iter()
                            .find(|&&(_, home)| home == domain.mask)
                            .map_or(0, |&(count, _)| count);
                        let rayon: usize = plan
                            .rayon
                            .iter()
                            .filter(|&&(_, home)| home == Some(domain.mask))
                            .map(|&(width, _)| width)
                            .sum();
                        assert!(held <= domain.cores, "{case}");
                        assert!(
                            rayon == 0 || (rayon >= 2 && held + rayon <= domain.cores),
                            "{case}"
                        );
                    }
                }
            }
        }
    }

    /// No strategy group has a home with fewer than two workers: a single core
    /// left beside the workers joins the group without a home.
    #[test]
    fn test_planner_never_homes_a_lone_strategy_worker() {
        let (topology, a, b) = two_domains();
        let allowed = set(16..32);
        let plan = |workers| {
            let request = Request {
                workers: Some(workers),
                share: None,
                shape: Shape::Packed,
                quota: None,
            };
            plan_cores(
                Some(&topology),
                Some(&allowed),
                Some(18),
                request,
                1,
                |_| (0, 0),
            )
        };
        let seven = plan(7);
        assert_eq!(blocks(seven.homes.as_ref().unwrap()), [(7, a)]);
        assert_eq!(seven.rayon, [(8, Some(b)), (1, None)]);
        assert_eq!(seven.charges, [(16, 7), (24, 8)]);
        let nine = plan(9);
        assert_eq!(blocks(nine.homes.as_ref().unwrap()), [(7, a), (2, b)]);
        assert_eq!(nine.rayon, [(6, Some(b)), (1, None)]);
    }

    /// A cgroup quota below the usable cores sizes the plan by the quota and
    /// writes no mask. An explicit worker count still wins, and a quota at or
    /// above the cores changes nothing.
    #[test]
    fn test_planner_respects_the_cpu_quota() {
        let (topology, _, _) = two_domains();
        let allowed = set(16..32);
        let plan = |workers, share, quota| {
            let request = Request {
                workers,
                share,
                shape: Shape::Auto,
                quota,
            };
            plan_cores(
                Some(&topology),
                Some(&allowed),
                Some(18),
                request,
                1,
                |_| (0, 0),
            )
        };
        assert_eq!(plan(None, Some(0.5), Some(2)), CorePlan::unhomed(1, 1));
        assert_eq!(plan(None, None, Some(6)), CorePlan::unhomed(4, 2));
        assert_eq!(plan(Some(8), None, Some(2)), CorePlan::unhomed(8, 1));
        assert_eq!(plan(None, None, Some(16)), plan(None, None, None));
        assert_eq!(plan(None, None, Some(64)), plan(None, None, None));
        assert!(plan(None, None, None).homes.is_some());
    }

    /// Domains holding other runners' workers come last.
    #[test]
    fn test_planner_prefers_unoccupied_domains() {
        let four = self::topology(
            &[range(0..8), range(8..16), range(16..24), range(24..32)],
            &[],
        );
        let request = Request {
            workers: Some(8),
            share: None,
            shape: Shape::Packed,
            quota: None,
        };
        let busy = |key| if key == 0 { (8, 8) } else { (0, 0) };
        let plan = plan_cores(Some(&four), Some(&set(0..32)), Some(3), request, 1, busy);
        assert_eq!(blocks(plan.homes.as_ref().unwrap()), [(8, set(8..16))]);
        assert_eq!(
            plan.rayon,
            [
                (8, Some(set(16..24))),
                (8, Some(set(24..32))),
                (8, Some(set(0..8)))
            ]
        );
        assert_eq!(plan.charges, [(8, 8), (16, 8), (24, 8), (0, 8)]);

        // Charges add up in the table and leave it when dropped.
        let first = with_occupancy(|table| Charge::acquire_entries(table, vec![(0, 8, 8)]));
        let second = with_occupancy(|table| Charge::acquire_entries(table, vec![(8, 8, 8)]));
        let third = with_occupancy(|table| Charge::acquire_entries(table, vec![(0, 0, 2)]));
        assert_eq!(Charge::table(), [(0, 10), (8, 8)]);
        assert_eq!(with_occupancy(|table| occupancy_of(table, 8)), (8, 8));
        drop(second);
        assert_eq!(Charge::table(), [(0, 10)]);
        drop((first, third));
        assert!(Charge::table().is_empty());

        // Counts are exact, so releasing a huge charge keeps a smaller one.
        let wide = usize::MAX as u128;
        let huge = with_occupancy(|table| Charge::acquire_entries(table, vec![(0, 0, wide)]));
        let more = with_occupancy(|table| Charge::acquire_entries(table, vec![(0, 1, 1)]));
        assert_eq!(Charge::table(), [(0, wide + 1)]);
        drop(huge);
        assert_eq!(Charge::occupied(), [(0, 1, 1)]);
        drop(more);
        assert!(Charge::table().is_empty());
    }

    /// Runners planned one after another from the same CPU spread their
    /// workers over the domains, though each plans strategy workers on every
    /// other domain: workers order domains by other runners' workers first.
    #[test]
    fn test_planner_spreads_runners_by_worker_occupancy() {
        let four = self::topology(
            &[range(0..8), range(8..16), range(16..24), range(24..32)],
            &[],
        );
        let request = Request {
            workers: Some(8),
            share: None,
            shape: Shape::Auto,
            quota: None,
        };
        let mut charges = Vec::new();
        let mut homes = Vec::new();
        for _ in 0..4 {
            let plan = plan_cores(Some(&four), Some(&set(0..32)), Some(3), request, 1, |key| {
                with_occupancy(|table| occupancy_of(table, key))
            });
            assert_eq!(plan.parallelism, 24);
            homes.push(blocks(plan.homes.as_ref().unwrap()));
            charges.push(with_occupancy(|table| Charge::acquire(table, &plan)));
        }
        assert_eq!(
            homes,
            [
                [(8, set(0..8))],
                [(8, set(8..16))],
                [(8, set(16..24))],
                [(8, set(24..32))]
            ]
        );
        assert!(
            Charge::occupied()
                .iter()
                .all(|&(_, workers, total)| workers == 8 && total == 32)
        );
        drop(charges);
        assert!(Charge::occupied().is_empty());
    }

    /// Manual homes are taken as given, and strategies without listed groups
    /// get the cores the workers leave.
    #[test]
    fn test_planner_manual_homes() {
        let (topology, a, b) = two_domains();
        let allowed = set(16..32);
        let workers = [
            Home::new(NZUsize!(4), range(16..24)),
            Home::new(NZUsize!(4), range(24..32)),
        ];
        let rayon = [
            Home::new(NZUsize!(2), range(16..24)),
            Home::new(NZUsize!(6), range(24..32)),
        ];
        let plan = plan_manual(Some(&topology), &allowed, &workers, &rayon, None);
        assert_eq!((plan.workers, plan.parallelism), (8, 8));
        assert_eq!(blocks(plan.homes.as_ref().unwrap()), [(4, a), (4, b)]);
        assert_eq!(plan.rayon, [(2, Some(a)), (6, Some(b))]);
        assert_eq!(plan.charges, [(16, 6), (24, 10)]);
        let plan = plan_manual(Some(&topology), &allowed, &workers, &[], Some(8));
        assert_eq!(plan.rayon, [(8, None)]);

        // A home spanning domains is charged nowhere, and a strategy without a
        // home is charged to the one domain the starting mask lies in.
        let spanning = [Home::new(NZUsize!(4), range(20..28))];
        let plan = plan_manual(Some(&topology), &allowed, &spanning, &[], None);
        assert!(plan.charges.is_empty() && plan.worker_charges.is_empty());
        let pair = [Home::new(NZUsize!(2), range(16..20))];
        let plan = plan_manual(Some(&topology), &a, &pair, &[], None);
        assert_eq!(plan.charges, [(16, 8)]);
        assert_eq!(plan.worker_charges, [(16, 2)]);

        // Without a topology, homes and groups still apply, uncharged.
        let plan = plan_manual(None, &allowed, &workers, &rayon, None);
        assert_eq!(blocks(plan.homes.as_ref().unwrap()), [(4, a), (4, b)]);
        assert_eq!(plan.rayon, [(2, Some(a)), (6, Some(b))]);
        assert!(plan.charges.is_empty());

        // Charges are exact even for the widest strategy.
        let huge = [Home::new(NonZeroUsize::MAX, range(16..24))];
        let plan = plan_manual(Some(&topology), &allowed, &workers, &huge, None);
        assert_eq!(plan.charges, [(16, usize::MAX as u128 + 4), (24, 4)]);

        // A worker count that differs from the homes, and a home outside the
        // mask, are errors.
        for case in [
            catch_unwind(|| plan_manual(Some(&topology), &allowed, &workers, &[], Some(4))),
            catch_unwind(|| plan_manual(Some(&topology), &a, &workers, &[], None)),
        ] {
            assert!(case.is_err());
        }
    }

    /// A strategy of the planned parallelism gets the planned groups, and
    /// another parallelism scales them in proportion.
    #[test]
    fn test_rayon_plan_scales_widths() {
        let (_, a, b) = two_domains();
        let widths = |plan: Plan| -> Vec<(usize, Vec<usize>)> {
            plan.homes()
                .iter()
                .map(|home| (home.width().get(), home.cpus().to_vec()))
                .collect()
        };
        let cells = RayonPlan::new(vec![(4, Some(a)), (4, Some(b))], false);
        assert_eq!(cells.parallelism(), NZUsize!(8));
        assert_eq!(
            widths(cells.plan(NZUsize!(8))),
            [(4, range(16..24)), (4, range(24..32))]
        );
        assert_eq!(
            widths(cells.plan(NZUsize!(6))),
            [(3, range(16..24)), (3, range(24..32))]
        );
        assert_eq!(
            widths(cells.plan(NZUsize!(16))),
            [(8, range(16..24)), (8, range(24..32))]
        );
        let uneven = RayonPlan::new(vec![(8, Some(b)), (4, Some(a))], false);
        assert_eq!(
            widths(uneven.plan(NZUsize!(6))),
            [(4, range(24..32)), (2, range(16..24))]
        );
        let unhomed = RayonPlan::new(vec![(4, None)], false);
        assert_eq!(widths(unhomed.plan(NZUsize!(2))), [(2, Vec::new())]);

        // No scaled group has a home with fewer than two workers: the
        // narrowest planned group, the last among equals, makes way, and a
        // last group too narrow loses its home.
        assert_eq!(widths(cells.plan(NZUsize!(2))), [(2, range(16..24))]);
        assert_eq!(widths(cells.plan(NZUsize!(3))), [(3, range(16..24))]);
        assert_eq!(widths(cells.plan(NZUsize!(1))), [(1, Vec::new())]);
        assert_eq!(widths(uneven.plan(NZUsize!(3))), [(3, range(24..32))]);
        let four = RayonPlan::new(
            (0..4)
                .map(|domain| (4, Some(set(range(domain * 8..domain * 8 + 8)))))
                .collect(),
            false,
        );
        assert_eq!(
            widths(four.plan(NZUsize!(4))),
            [(2, range(0..8)), (2, range(8..16))]
        );
        assert_eq!(
            widths(four.plan(NZUsize!(7))),
            [(3, range(0..8)), (2, range(8..16)), (2, range(16..24))]
        );
        let leftover = RayonPlan::new(vec![(8, Some(b)), (1, None)], false);
        assert_eq!(widths(leftover.plan(NZUsize!(1))), [(1, Vec::new())]);
        assert_eq!(
            widths(leftover.plan(NZUsize!(5))),
            [(4, range(24..32)), (1, Vec::new())]
        );

        // Manual plans keep their masks whatever the topology.
        assert!(
            RayonPlan::new(vec![(4, Some(a))], true)
                .plan(NZUsize!(4))
                .forced_masks()
        );
        assert!(!cells.plan(NZUsize!(8)).forced_masks());
    }

    /// A pool packed into one domain has no map. Over two domains, each
    /// worker's peers are its block, and every CPU of a used domain maps to
    /// the block homed there, even where the home is narrower than the domain.
    #[test]
    fn test_worker_map_needs_two_homes() {
        let (topology, _, _) = two_domains();
        let allowed = set(16..32);
        let homes = |allowed: &CpuSet, caller, workers| {
            let request = Request {
                workers: Some(workers),
                share: None,
                shape: Shape::Packed,
                quota: None,
            };
            plan_cores(
                Some(&topology),
                Some(allowed),
                Some(caller),
                request,
                1,
                |_| (0, 0),
            )
            .homes
            .unwrap()
        };
        assert!(WorkerMap::new(&homes(&allowed, 18, 8), &topology.domains).is_none());

        let map = WorkerMap::new(&homes(&allowed, 27, 12), &topology.domains).unwrap();
        for index in 0..8 {
            assert_eq!(map.peers(index), 0x0ff);
        }
        for index in 8..12 {
            assert_eq!(map.peers(index), 0xf00);
        }
        for cpu in 24..32 {
            assert_eq!(map.by_cpu(cpu), 0x0ff);
        }
        for cpu in 16..24 {
            assert_eq!(map.by_cpu(cpu), 0xf00);
        }
        assert_eq!(map.by_cpu(0), 0);
        assert_eq!(map.by_cpu(CPU_SETSIZE), 0);
        assert_eq!(map.peers(12), 0);
        assert!(map.is_enabled());
        map.refuse(3);
        assert!(!map.is_enabled());

        let narrow = set((16..20).chain(24..32));
        let map = WorkerMap::new(&homes(&narrow, 24, 12), &topology.domains).unwrap();
        assert_eq!(map.by_cpu(23), 0xf00);
        assert_eq!(map.by_cpu(24), 0x0ff);

        // Manual homes on parts of one domain are peers, and a home that
        // spans two domains leaves no map.
        let parts = [set(16..20), set(20..24), set(24..32)];
        let map = WorkerMap::new(&parts, &topology.domains).unwrap();
        assert_eq!(
            (0..3).map(|index| map.peers(index)).collect::<Vec<_>>(),
            [0b011, 0b011, 0b100]
        );
        assert_eq!(map.by_cpu(22), 0b011);
        let spanning = [set(20..28), set(28..32)];
        assert!(WorkerMap::new(&spanning, &topology.domains).is_none());

        // Fake maps for scheduler tests.
        let map = WorkerMap::fake(&[2, 2]).unwrap();
        assert_eq!(
            (0..4).map(|index| map.peers(index)).collect::<Vec<_>>(),
            [0b0011, 0b0011, 0b1100, 0b1100]
        );
        assert_eq!(map.by_cpu(1), 0b1100);
        assert!(WorkerMap::fake(&[4]).is_none());
    }

    /// A worker that wakes outside its home's domain disables the map until it
    /// wakes back inside. A refused home disables it for good, and an unknown
    /// CPU changes nothing.
    #[test]
    fn test_worker_map_drift_is_reversible() {
        // Workers 0 and 1 are homed at CPU 0, workers 2 and 3 at CPU 1.
        let map = WorkerMap::fake(&[2, 2]).unwrap();
        map.check(0, Some(0));
        assert!(map.is_enabled());

        // Worker 0 wakes on CPU 1, then returns.
        map.check(0, Some(1));
        assert!(!map.is_enabled());
        map.check(0, None);
        assert!(!map.is_enabled());
        map.check(1, Some(0));
        assert!(!map.is_enabled());
        map.check(0, Some(0));
        assert!(map.is_enabled());

        // Two workers away: the map waits for both.
        map.check(0, Some(5));
        map.check(3, Some(0));
        map.check(0, Some(0));
        assert!(!map.is_enabled());
        map.check(3, Some(1));
        assert!(map.is_enabled());

        // A refused worker keeps its bit, wherever it wakes.
        map.refuse(2);
        assert!(!map.is_enabled());
        map.check(2, Some(1));
        assert!(!map.is_enabled());
    }

    #[cfg_attr(miri, ignore)]
    #[test]
    fn test_widened_restores_on_unwind() {
        const TEST: &str = "test_widened_restores_on_unwind";
        let Some(start) = CpuSet::current() else {
            return skip(TEST, "the affinity mask is unreadable");
        };
        let cpu = start.cpus().next().unwrap();

        // The mask is widened during the call and restored after, also when
        // the call unwinds.
        let mask = |established| (established, CpuSet::current());
        assert!(set([cpu]).apply());
        assert_eq!(widened(start, mask), (true, Some(start)));
        assert_eq!(CpuSet::current(), Some(set([cpu])));
        let result = catch_unwind(AssertUnwindSafe(|| {
            widened(start, |_| {
                assert_eq!(CpuSet::current(), Some(start));
                panic!("the call unwinds");
            })
        }));
        assert!(result.is_err());
        assert_eq!(CpuSet::current(), Some(set([cpu])));

        // A refused write leaves the thread on its own mask, and says so.
        if start != set([cpu]) {
            let denied = deny_after(0);
            assert_eq!(widened(start, mask), (false, Some(set([cpu]))));
            drop(denied);
            assert_eq!(CpuSet::current(), Some(set([cpu])));
        }

        // A write the kernel accepts but narrows is no starting mask either,
        // and the thread still gets its own mask back.
        let pair = set(start.cpus().take(2));
        if start.cpus().count() > 2 {
            let clip = clip_to(pair);
            assert_eq!(widened(start, mask), (false, Some(pair)));
            assert_eq!(CpuSet::current(), Some(set([cpu])));
            let result = catch_unwind(AssertUnwindSafe(|| {
                widened(start, |_| {
                    assert_eq!(CpuSet::current(), Some(pair));
                    panic!("the call unwinds");
                })
            }));
            assert!(result.is_err());
            assert_eq!(CpuSet::current(), Some(set([cpu])));

            // So does one that installs a revised mask and reports failure.
            let failing = fail_writes();
            assert!(!start.apply());
            assert_eq!(CpuSet::current(), Some(pair));
            assert!(!set([cpu]).apply());
            assert_eq!(CpuSet::current(), Some(set([cpu])));
            assert_eq!(widened(start, mask), (false, Some(pair)));
            drop((failing, clip));
            assert_eq!(CpuSet::current(), Some(set([cpu])));
        }

        // A thread with the starting mask keeps it.
        assert!(start.apply());
        assert_eq!(widened(start, mask), (true, Some(start)));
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
        let homes = Homes::new(start, vec![set([rejected]), set([rejected])]);

        // A refused pool worker takes the starting mask, not the one it had.
        assert!(set([cpu]).apply());
        assert_eq!(homes.enter(1), Entry::Refused);
        assert_eq!(CpuSet::current(), Some(start));

        // A refused worker zero gets no guard and keeps the starting mask.
        let (entered, restore) = homes.enter_runner();
        assert!(!entered && restore.is_none());
        assert_eq!(CpuSet::current(), Some(start));

        // A worker already on its home writes nothing and needs no guard.
        let homes = Homes::new(start, vec![start, set([cpu])]);
        assert_eq!(homes.enter(0), Entry::Stayed);
        let (entered, restore) = homes.enter_runner();
        assert!(entered && restore.is_none());

        // A worker that moves is verified within its home, which needs a
        // home narrower than the starting mask.
        if start == set([cpu]) {
            return skip(TEST, "one CPU is allowed, so no home can be narrower");
        }
        assert_eq!(homes.enter(1), Entry::Moved);
        assert_eq!(CpuSet::current(), Some(set([cpu])));
        assert!(start.apply());
    }
}
