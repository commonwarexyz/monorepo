//! Configuration for a [`Region`](crate::bcmalloc::Region) and for the global allocator.

/// How much of the reserved memory is backed by physical pages when the region is created.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Commit {
    /// Pages are backed on first use, and pages that stay idle go back to the operating system.
    /// Start-up is instant and the footprint follows the workload. A pin that
    /// [`Config::prefault_pin`] asks to prefault is backed when the region is created instead.
    #[default]
    Lazy,
    /// Every page of the chunks, of the metadata that describes them and of the heap slots is
    /// backed before the region is returned and stays backed: idle memory is never given back,
    /// so an allocation never waits for a page fault. The bin slots of a heap, about 281 KiB,
    /// are backed when a thread first claims the heap, so that heaps nobody uses cost nothing.
    /// The whole capacity is in the process's memory from the start, and creating the region
    /// fails if the system does not back it.
    Populate,
    /// As `Populate`, and the pages are also pinned in RAM so they are never swapped out, along
    /// with the allocator's metadata. This needs a high enough `RLIMIT_MEMLOCK`, and creating the
    /// region fails without it. A fork does not copy memory locks, so in the child the pages stay
    /// but are not pinned.
    Lock,
}

/// How much address space a region manages, which is the most memory it can ever hand out.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Capacity {
    /// The allocator reserves so much that the capacity is not what a program runs out of: on
    /// Linux 16 TiB, or less where the address space or a limit on it is smaller, and on macOS
    /// 1 TiB. Address space that is never used costs nothing, so a program that does not know
    /// how much memory it will need does not have to guess. [`Stats::capacity`] tells what the
    /// region got. This is not allowed together with [`Commit::Populate`] or [`Commit::Lock`],
    /// which back all of the capacity with memory.
    ///
    /// [`Stats::capacity`]: crate::bcmalloc::Stats::capacity
    #[default]
    Auto,
    /// Exactly this many bytes, rounded down to a multiple of 64 KiB. Allocations fail once it
    /// is used up, and creating the region fails if the system cannot reserve it. This is the
    /// choice of a program that wants a hard ceiling on its memory, and the only one whose
    /// whole capacity can be backed up front.
    Fixed(usize),
}
/// Who gives idle memory back to the operating system.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Purge {
    /// Threads that allocate run the purge clock from their slower operations, a bounded amount
    /// of work at a time. Nothing else is needed, and a program that stops allocating keeps what
    /// it freed until it calls [`Bcmalloc::maintain`](crate::bcmalloc::Bcmalloc::maintain) or
    /// [`Bcmalloc::trim`](crate::bcmalloc::Bcmalloc::trim). What the heap of a thread that lives
    /// keeps for reuse stays until that thread calls
    /// [`Bcmalloc::flush_thread`](crate::bcmalloc::Bcmalloc::flush_thread) or exits.
    #[default]
    Inline,
    /// Threads that allocate never give memory back. The program calls
    /// [`Bcmalloc::maintain`](crate::bcmalloc::Bcmalloc::maintain) from a thread or a task of its
    /// own instead, as TCMalloc and jemalloc run their release from a background thread, so that
    /// no allocation gives pages back itself. An allocation that finds nothing else free can still
    /// wait for the 4 MiB of chunks that a call of `maintain` is giving back.
    Manual,
}

/// Region settings. Every method is `const`, so a configuration can sit in a `static`.
///
/// ```
/// use commonware_allocator::bcmalloc::{Capacity, Commit, Config};
///
/// // A fixed 256 MiB heap that is fully resident and pinned, so allocation never page faults.
/// const CONFIG: Config = Config::new()
///     .capacity(Capacity::Fixed(256 << 20))
///     .max_heaps(64)
///     .commit(Commit::Lock);
/// assert_eq!(CONFIG.capacity_mode(), Capacity::Fixed(256 << 20));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    capacity: Capacity,
    pinned: usize,
    prefault_pin: bool,
    max_heaps: usize,
    huge_pages: bool,
    numa: bool,
    commit: Commit,
    purge: Purge,
    /// Whether the region commits its memory in steps, if a test says so. See
    /// [`Config::commits_in_steps`].
    #[cfg(any(test, feature = "fuzz"))]
    stepped: Option<bool>,
}

impl Config {
    /// The defaults are a capacity that the allocator picks with nothing pinned, 4096 heaps,
    /// lazy commit, idle memory given back by the threads that allocate, and transparent huge
    /// pages on Linux.
    pub const fn new() -> Self {
        Self {
            capacity: Capacity::Auto,
            pinned: 0,
            prefault_pin: false,
            max_heaps: 4096,
            huge_pages: cfg!(target_os = "linux"),
            numa: true,
            commit: Commit::Lazy,
            purge: Purge::Inline,
            #[cfg(any(test, feature = "fuzz"))]
            stepped: None,
        }
    }

    /// Sets how much address space the region manages. See [`Capacity`].
    #[must_use]
    pub const fn capacity(mut self, capacity: Capacity) -> Self {
        self.capacity = capacity;
        self
    }

    /// Sets how many bytes the region keeps once it holds them, rounded down to a multiple of
    /// 64 KiB and at most the capacity. Zero pins nothing, which is the default.
    ///
    /// Applies under [`Commit::Lazy`] for both [`Capacity::Auto`] and [`Capacity::Fixed`].
    /// Regions backed up front with [`Commit::Populate`] or [`Commit::Lock`] already keep their
    /// entire capacity and ignore this setting.
    ///
    /// Idle memory goes back to the operating system only while the region holds more than this,
    /// counting the 64 KiB chunks that are in use or were freed and not given back since,
    /// wherever they lie. Up to 4 MiB above the pin stay as well. Where the region is made usable
    /// in steps, as on Linux, the pin is made usable when the region is created, in equal shares
    /// of whole 4 MiB at the places where memory is first taken, four of them on a machine with
    /// one NUMA node, so that a program that starts does not wait for those steps. A pin too
    /// small for a share at each place makes nothing usable early. If the system refuses a share,
    /// that memory is made usable as it is needed, like the rest. The allocator does not touch
    /// it unless [`prefault_pin`](Self::prefault_pin) asks, so its pages come on first use, or
    /// at once for a program that has locked its future memory.
    #[must_use]
    pub const fn pin(mut self, bytes: usize) -> Self {
        self.pinned = bytes;
        self
    }

    /// Sets whether the shares of the pin are also backed with pages when the region is created,
    /// with the entries of the bitmap, the chunk map and the slab descriptors that describe them,
    /// so that neither a first allocation from them nor its bookkeeping waits for a page fault.
    ///
    /// Applies under [`Commit::Lazy`] when a pin is set. On multi-node Linux systems, shares are
    /// split only across NUMA nodes permitted by the CPU affinity of the thread that creates the
    /// region. Where the region is usable from the start, as on macOS, the same shares are backed.
    /// A share that the system refuses to commit or populate is skipped.
    ///
    /// Populated shares count toward [`Stats::resident`](crate::bcmalloc::Stats::resident) and
    /// the pin floor from creation, so unused shares stay warm while the region is at or below
    /// its pin and can be reclaimed by purging or trimming if the region grows above the pin
    /// elsewhere. False by default, and it does nothing without a pin.
    #[must_use]
    pub const fn prefault_pin(mut self, enabled: bool) -> Self {
        self.prefault_pin = enabled;
        self
    }

    /// Sets how many threads get a heap of their own.
    ///
    /// Each running thread holds one heap. Through [`Bcmalloc`](crate::bcmalloc::Bcmalloc), threads past
    /// this many share a few spare heaps, one call at a time, which is slower, and a
    /// [`Region`](crate::bcmalloc::Region) used directly hands out no more heaps than this.
    /// Below this many, [`Region::heap`](crate::bcmalloc::Region::heap) can still return `None`
    /// while another thread holds a free heap for a moment, and a later call may succeed. Set it
    /// to the most threads the program runs at once, with some room to spare.
    #[must_use]
    pub const fn max_heaps(mut self, heaps: usize) -> Self {
        self.max_heaps = heaps;
        self
    }

    /// Asks Linux to back part of the region with transparent huge pages, which is the default
    /// there. Other platforms ignore it.
    ///
    /// Huge pages cut the cost of address translation for programs whose working set is larger
    /// than the TLB covers with small pages. Only heaps that have grown past a threshold, and
    /// blocks of 2 MiB or more, take memory from them, and it goes back to the system one whole
    /// 2 MiB page at a time.
    #[must_use]
    pub const fn huge_pages(mut self, enabled: bool) -> Self {
        self.huge_pages = enabled;
        self
    }

    /// Splits the region into one part per NUMA node on Linux machines with more than one, which is
    /// the default. Each part prefers the memory of its node, and a heap takes its slabs from the
    /// part of the node its thread started on, so that a thread's memory is local to it. Other
    /// platforms and single-node machines ignore it.
    #[must_use]
    pub const fn numa(mut self, enabled: bool) -> Self {
        self.numa = enabled;
        self
    }

    /// Sets how eagerly the region is backed by physical memory.
    #[must_use]
    pub const fn commit(mut self, commit: Commit) -> Self {
        self.commit = commit;
        self
    }

    /// Sets who gives idle memory back to the operating system.
    #[must_use]
    pub const fn purge(mut self, purge: Purge) -> Self {
        self.purge = purge;
        self
    }

    /// The configured capacity.
    pub const fn capacity_mode(&self) -> Capacity {
        self.capacity
    }

    /// The configured number of heaps.
    pub const fn heap_count(&self) -> usize {
        self.max_heaps
    }

    /// How many bytes the region keeps once it holds them. Applies only under [`Commit::Lazy`].
    pub(crate) const fn pinned(&self) -> usize {
        match self.commit {
            Commit::Lazy => self.pinned,
            Commit::Populate | Commit::Lock => 0,
        }
    }

    /// Whether the pin is backed with pages when the region is created.
    pub(crate) const fn prefaults_pin(&self) -> bool {
        self.prefault_pin && matches!(self.commit, Commit::Lazy)
    }

    pub(crate) const fn wants_huge_pages(&self) -> bool {
        self.huge_pages
    }

    pub(crate) const fn wants_numa(&self) -> bool {
        self.numa
    }

    pub(crate) const fn commit_mode(&self) -> Commit {
        self.commit
    }

    pub(crate) const fn purge_mode(&self) -> Purge {
        self.purge
    }

    /// Whether the region is reserved as memory that cannot be used and committed in steps as
    /// it is needed, which is what Linux does. A region that is backed up front has nothing left
    /// to commit, and Miri has no memory protection.
    pub(crate) const fn commits_in_steps(&self) -> bool {
        #[cfg(any(test, feature = "fuzz"))]
        let wanted = match self.stepped {
            Some(stepped) => stepped,
            None => cfg!(target_os = "linux"),
        };
        #[cfg(not(any(test, feature = "fuzz")))]
        let wanted = cfg!(target_os = "linux");
        wanted && matches!(self.commit, Commit::Lazy) && !cfg!(miri)
    }

    /// Makes the region commit its memory in steps or not, whatever the system. Tests use this
    /// to run the protocol of Linux elsewhere.
    #[cfg(any(test, feature = "fuzz"))]
    pub(crate) const fn stepped(mut self, stepped: bool) -> Self {
        self.stepped = Some(stepped);
        self
    }
}

impl Default for Config {
    fn default() -> Self {
        Self::new()
    }
}
