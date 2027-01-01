# How mailloc works

**Tldr.** mailloc is a global allocator for Rust programs that run for a long time, on many threads, and free memory on threads other than the one that allocated it. It reserves one region of address space when the program starts and carves everything out of it. The program can size the region, which is then a hard ceiling on its memory, or leave it to the allocator, which reserves more than the program can use. A thread allocates by popping a pointer off a small stack for the size class, and frees by pushing it back, with no atomic instructions and without touching the block. Blocks freed by another thread travel home in batches of pointers, so neither thread walks or writes memory that the other core holds, and small blocks that fill whole cache lines are reused where they are freed. Idle memory goes back to the operating system on a clock. On Linux, heaps big enough to fill transparent huge pages get them, and give them back whole.

This document explains the design, where each idea comes from, and what each choice costs. The measurements are in [BENCHMARKS.md](BENCHMARKS.md).

## 1. Introduction

Most programs never think about their allocator, and that is the right default. A few programs live for months, run hundreds of threads, hand work from one thread to another, and care a great deal about what their memory does under load. A database, a network proxy and a consensus node all look like this. Their allocator needs three things.

1. **A bound, for the program that wants one.** A program should be able to know up front how much memory it can use, and running out should then be a plain refusal and not a slow slide into the OOM killer. TigerBeetle takes this to its conclusion and allocates nothing after start-up[^tigerbeetle]. We want the same discipline on offer while still serving an ordinary Rust program, which does not know how much memory it needs and should not have to guess.
2. **No contention on the hot path.** Allocation should touch only memory that belongs to the calling thread. Freeing should be cheap even when the block was allocated somewhere else, because in a pipeline one thread allocates and another frees.
3. **Memory that comes back.** A burst of one size should not strand memory that a later burst of another size needs, and memory that stays idle should go back to the system.

mailloc is built from techniques that other allocators have proven, put together around those three goals.

| Idea                                                    | Where it comes from                                |
| ------------------------------------------------------- | -------------------------------------------------- |
| One reservation, a hard limit when the program sizes it | TigerBeetle's static allocation[^tigerbeetle]      |
| A reservation too large to matter, committed in steps   | scalloc[^scalloc], PartitionAlloc and Go           |
| Purge passes that cost what there is to give back       | mimalloc's arena summaries[^mimalloc]              |
| Chunks claimed with one atomic change to a bitmap word  | LLFree[^llfree]                                    |
| Any empty slab can become any size class                | jwmalloc's uniform slab pool[^jwmalloc]            |
| Size classes 8 bytes apart for small values             | TCMalloc[^tcmalloc] and mimalloc[^mimalloc]        |
| Large requests served as runs of their own              | jemalloc's large extents[^jemalloc]                |
| Per-thread caches that are arrays of pointers           | jemalloc[^jemalloc] and TCMalloc[^tcmalloc]        |
| Caches that grow when a class keeps missing             | TCMalloc's per-CPU cache sizing[^tcmalloc]         |
| Remote frees sent home to the owning heap in batches    | snmalloc[^snmalloc]                                |
| Blocks go home unless they are small and own their lines | Hoard's ownership rule[^hoard]                    |
| Free blocks tracked in a bitmap outside the slab        | jemalloc's slab bitmaps[^jemalloc]                 |
| A map from address to owner and size class              | the pagemaps of TCMalloc and snmalloc              |
| Huge pages for heaps that fill them, given back whole   | Temeraire[^temeraire] and mimalloc[^mimalloc-thp]  |
| Fresh memory is not cleared again                       | mimalloc[^mimalloc] and jemalloc[^jemalloc]        |
| A realloc that keeps a block that still fits            | mimalloc[^mimalloc]                                |
| One part of the address space per NUMA node             | the node-local arenas common to server allocators  |
| Per-thread counters summed on demand                    | the statistics of TCMalloc and jemalloc            |

## 2. Background

Rust gives a global allocator a small contract[^globalalloc]. A small C library in the repository also exposes the allocator as malloc and free, for preloading into C programs. A C free carries no size, so it reads the block's class, or a huge block's length, from the chunk map described below. The library defines C++'s operators new and delete as well, as the preload libraries of mimalloc, snmalloc and jemalloc do, so that a C++ program's allocations skip the runtime's operator and its call through the dynamic linker. A new that cannot allocate must run the program's new-handler and throw std::bad_alloc, and no C++ exception may unwind through a Rust frame, so the throwing forms are a few instructions of assembly that call the allocator and, when it fails, jump to the C++ runtime's own operator, which retries, runs the handler and throws with nothing of the library left on the stack.

- Every free carries the layout that the block was allocated with.
- The allocator must never unwind, and it must not allocate while it allocates. A lot of the standard library allocates, so the allocator stays on the thread-local storage and atomics that are documented not to.
- Returning null means failure, and the caller decides what to do.

The allocator is built in layers, from the thread down to the reservation.

![Threads sit on heaps, heaps keep bins and own slabs, slabs are runs of chunks, chunks live in one bitmap, and the bitmap describes one reservation](assets/layers.svg)

**Figure 1.** The layers. A thread owns a heap. A heap keeps a bin of free block pointers for each size class and owns slabs, each a run of 64 KiB chunks. A bitmap with one bit per chunk says which chunks are in use. Everything lives in one mapping.

## 3. The region

At first use the allocator asks the operating system for one big mapping and never asks for address space again. Nothing in it is backed by a physical page until it is touched, so the reservation costs address space and nothing else.

**Capacity.** How big the mapping is can be left to the allocator or chosen by the program, as mimalloc offers both arenas that grow on demand and memory reserved up front.

| | `Capacity::Auto` (the default) | `Capacity::Fixed(bytes)` |
|---|---|---|
| Who sizes the region | The allocator, from what the system allows. `Stats::capacity` tells the result | The program. It gets exactly that or an error |
| What it means | No ceiling that a program reaches | A hard ceiling, where running out is a refused allocation |
| Backing | Lazy only | Lazy, or all of it up front with `Commit::Populate` or `Commit::Lock` |
| What it keeps | `Config::pin` bytes when lazy, committed at start-up on Linux, backed with pages then too with `Config::prefault_pin`, and not given back while the region holds no more, as section 10 describes | `Config::pin` bytes when lazy (and backed then with `Config::prefault_pin`), or all of it when backed up front |
| Linux | 16 TiB, or an eighth of the address space, or what makes the whole reservation half of what `RLIMIT_AS` leaves, whichever is least | As given |
| macOS | 1 TiB | As given |

Sixteen tebibytes is an eighth of the 47-bit address space of x86-64, and the allocator measures the address space it has, because Linux on aarch64 can be configured with as little as 39 bits. Reserving that much is safe only because untouched parts of the region cost nothing, which the next paragraphs make true on Linux and which holds on macOS as it is. macOS takes about 0.65 ms to map each tebibyte, so the default there is 1 TiB. If the system refuses the reservation, half is tried each time, down to 64 MiB. One refusal says more than the others: a program that has asked for all its future memory to be locked gets `EAGAIN` for a reservation larger than it may lock, pages or no pages, and the next try is then at most half of what it may still lock, which leaves the rest for its stacks.

The alternative to one large reservation is what mimalloc, jemalloc and TCMalloc do, which is to map segments as they are needed and find a block's segment through a page map. That would give back address space and survive a tight limit on it, but it would put a table between a pointer and its metadata that has to be published without locks, and runs could not cross segments. It is worth its cost only where address space is scarce, which on the 64-bit systems this allocator supports it is not.

One mapping is a choice, and it buys three things. A free finds its chunk map entry with a subtraction, a shift and one load, because the map is one array. A pointer that the allocator never handed out is told apart by one comparison against the range, with no load at all, which is what the C interface does with a foreign pointer. And the bitmap, the descriptors and the map stay plain arrays indexed by chunk number, with no table of segments to publish or look up. None of this needs the mapping to be small. It needs it to be one range, so the region grows inside its reservation and never by adding mappings.

The mapping holds the allocator's own metadata and the memory it hands out, laid out so that the zero-filled pages the kernel provides are already a valid starting state. Beyond the region's header, nothing is written at start-up.

![A memory map of the reservation with its header, heap slots, bin slots, slab descriptors, chunk map, bitmaps and chunks, and the arithmetic that turns a pointer into its chunk map entry and descriptor](assets/region-map.svg)

**Figure 2.** The reservation. Metadata costs about 1% of the managed memory, plus about 280 KiB of address space for the bin slots of each heap slot. A pointer finds its chunk map entry with a subtraction and a shift, and its slab descriptor with a mask on top.

Metadata sits next to the memory it describes and never inside a slab. The descriptors, the chunk map and the bitmaps are separate from the blocks the program uses, and the allocator does not keep its own state in the blocks it hands out. Only blocks on their way home to another heap carry allocator data, as section 7 describes.

The **chunk map** has one word per chunk. For every chunk of a slab it records the heap that owns the slab and the slab's size class. TCMalloc and snmalloc call this structure a pagemap. Here it is a flat array, because the region is one reservation. A free reads one word of it to learn both the size class and whether the block belongs to the calling thread's heap.

**Committing in steps.** On Linux the reservation starts out as memory that cannot be read or written, and is made usable in steps as chunks are needed. A range that was never made usable costs nothing but address space in every way that matters to a server:

- under strict overcommit (`vm.overcommit_memory=2`) it is not charged against the commit limit, where a writable mapping is charged in full whatever its flags;
- a program that locks its memory with `mlockall` does not have it filled with pages, where a writable 64 GiB mapping is populated until the kernel kills the program;
- it does not count against a limit on the process's data (`RLIMIT_DATA`);
- it is left out of core dumps, where a writable mapping is dumped whole, 66 GiB for a program with 29 MiB of memory.

PartitionAlloc, scudo and Go reserve their large ranges the same way, and TCMalloc and jemalloc commit inaccessible reservations piece by piece.

Chunks are taken from both ends of each part of the region, single chunks from the bottom and runs from the top, as section 4 describes. Each part therefore has two marks: how many bitmap words are committed at its low end, and how many at its high end. A step moves one mark and makes the same range of chunk numbers usable in every array that chunks index, which are the four arrays of the bitmap, the chunk map, the slab descriptors, and the chunks themselves, in that order.

![One part of the region with the memory committed at its low and high ends, the reserved memory between two marks, the same ranges committed in the bitmaps, the chunk map and the descriptors, and the four steps of a claim beyond a mark](assets/frontier.svg)

**Figure 3.** The commit frontier of one part. Memory between the marks is reserved and costs nothing. A claim that needs it commits first, and the marks only ever move towards each other.

No lock makes a step safe. The rules are these, and section 12 lists them with the rest of the allocator's invariants.

- **Commit before publish.** A mark is published, with an atomic maximum, only after every system call for its range has succeeded, metadata before chunks. A refused step publishes nothing.
- **Commit before claim.** A thread claims chunks, with the compare-and-swap of section 4, only after it has read marks that cover the whole run. Every chunk in use is therefore committed, and so is everything a free, a remote free or a lookup of a valid pointer touches.
- **Never decommit.** Nothing that a mark covers is made inaccessible again.
- **Ownership by compare-and-swap only.** Committing memory that is committed already changes nothing, so two threads may make the same step and both publish. Which of them gets a chunk is decided as it always was.
- **One step at a time.** The kernel changes the mappings of a process one call at a time, so threads that run out of committed memory together queue up there and then repeat what the thread before them did. A thread therefore takes a turn before it commits, and on its turn looks at the marks again. A thread that waits for a turn reads the turn and the marks, yields between its looks, and stops waiting as soon as the memory it needs is committed. In the workload `worker start` of the development suite, where 64 threads start together on 32 cores and each builds a working set of 4 MiB, the first pass handed out 12.5 million blocks a second with the turn and 10.2 million without it, with the steps of 4 MiB that the comparison below replaced, in a comparison side by side that is not among the recorded results. The turn saves work and protects nothing, and it is not fair: a thread can lose it to others, each of which commits a step. It is a word that names the process of the thread that has it, so that the child of a fork, which has none of its parent's other threads, takes over a turn that nobody is left to give back, unless it has the same process id, as section 15 says.
- **Uncommitted words read as free.** A search does not load a bitmap word beyond the marks. Nothing there can be in use, so the word counts as free, is committed, and is then claimed like any other. The search therefore looks at the same places in the same order as it would in a region that was usable from the start.

A step is an eighth of what the part has committed so far, at most 1 GiB and never less than the request. How small it may be depends on what memory costs the program once it is committed and before it is touched.

| Where | An end grows by at least | Because |
| ----- | ------------------------ | ------- |
| The system counts memory when it is committed: strict overcommit (`vm.overcommit_memory=2`), or a limit on the program's data (`RLIMIT_DATA`) | 4 MiB, one bitmap word | The charge follows what the program uses, an eighth more at most |
| The system counts memory when it is touched: the other two overcommit modes and no limit on data, which is how Linux comes | 64 MiB, after the first step of the end | A step is what threads that start together wait for, and here a larger one costs nothing |
| Memory is backed as it is committed: a program that locked its memory | The request | The rest of a step would be resident and unused |

The overcommit mode is read once, when the region is made, and counts as strict if it cannot be read. The limit on data is read before each step, since a program can set it at any time. For locked memory a step that would commit more than its request first commits one page of the request, which nothing can have touched, and looks whether the kernel backed it. If it did, that step and every later one is as small as its request.

The first step of an end is not raised to 64 MiB. It brings an eighth of the part with it, which for a program that prints one line is nothing, so such a program holds 4 MiB at each end it used, whatever the mode.

In the two modes that overcommit, the kernel honours the `MAP_NORESERVE` of the reservation and charges nothing when a range of it is made writable, only when a page is touched. Under strict overcommit it ignores the flag and charges the range at once.[^noreserve] On the benchmark machine, Linux 6.8 in the default mode, making 1 GiB of such a reservation writable left `Committed_AS` where it was and raised `VmData`, which is what a limit on data counts, by 1 GiB. So a larger step is free of charge exactly where the table allows it. Two things do see it. A core dump lists the committed range, though it only writes the pages that exist. And a program that calls `mlockall(MCL_CURRENT)` has what was committed and not yet touched backed with pages: for each end that had grown twice by then up to its last step, which is 64 MiB until the part holds 512 MiB and an eighth of the part from there, 1 GiB at most. Go grows its heap in arenas of 64 MiB for the same reason, and uses arenas of 4 MiB on Windows because committed memory is charged there.[^go-arena] mimalloc commits its arenas of 1 GiB whole on systems that overcommit and piece by piece elsewhere.[^mimalloc-commit]

With the larger steps one end of a part reaches 8 GiB in 33 steps, with the small ones in 59, and from there the limit of 1 GiB makes it one step for each further GiB. Each step is seven to ten system calls: seven change the protection of the chunks and of what describes them, one reads the limit on data where a larger step would be free, and two look whether the kernel backs memory as it is committed when the step would commit more than its request. If the kernel refuses a step, the smallest step that covers the request is tried before the request fails, because a limit that has no room for a large step may have room for a small one. A request only fails when nothing fits in committed memory and the kernel refused that smallest step. A run of more than one word gets no smaller step: once the kernel refuses the step for the first place it tries, it is looked for in committed memory alone.

The 64 MiB were chosen on the workload `worker start` of the development suite, in which twice as many threads as cores start together and each builds a working set of 4 MiB. Its first pass was measured with every policy side by side, 25 runs each in a rotating order on the benchmark machine with 64 threads on 32 cores, in comparisons that are not among the recorded results. The intervals are 95% bootstrap intervals of the median.

| Policy | Million blocks a second | Steps | Thread time spent waiting for a step |
| ------ | ----------------------- | ----- | ------------------------------------ |
| The region writable from the start, as before this design | 22.6 [21.1, 23.2] | none | none |
| An eighth, at least 4 MiB | 12.9 [12.6, 13.2] | 45 | 297 ms |
| An eighth, at least 8 MiB | 14.6 [14.1, 15.5] | 29 | 244 ms |
| An eighth, at least 16 MiB | 17.0 [16.0, 18.5] | 15 | 119 ms |
| An eighth, at least 32 MiB | 21.0 [18.9, 24.7] | 8 | 32 ms |
| An eighth, at least 64 MiB | 22.3 [21.0, 22.7] | 4 | 9 ms |
| An eighth, at least 128 MiB | 23.2 [21.9, 24.6] | 4 | 4 ms |
| An eighth, at least 1 GiB | 22.6 [20.7, 23.4] | 4 | 4 ms |
| The whole part in one step | 22.6 [21.2, 24.3] | 4 | 3 ms |
| Doubling, at least 4 MiB | 16.9 [15.9, 19.2] | 14 | 128 ms |
| Doubling only when a thread had waited | 17.3 [15.8, 18.1] | 14 | 131 ms |
| At least 64 MiB only when a thread had waited | 20.6 [19.4, 21.7] | 7 | 51 ms |

The whole difference to a region that is writable from the start is waiting. With steps of 4 MiB the 64 threads ran out of committed memory 45 times, each step took about 130 microseconds of system calls while every thread that needed memory waited its turn, and a thread spent 4.6 ms of a pass of 10 ms waiting. Huge pages and page faults did not differ by more than the steps explain. Steps of 64 MiB are the smallest that leave nothing to gain, and larger ones only add to what a core dump lists and a later `mlockall` backs. As implemented, with the first step of an end kept small, the pass runs at 20.9 [18.3, 22.8] against 22.1 [21.3, 24.3] for the old code and 12.8 [12.4, 13.5] before, over 30 runs. Two programs of mimalloc-bench that start many threads at once were then run as a check and not to choose anything: sh6bench took 0.0613 s [0.0607, 0.0616] against 0.0599 s for the old code and 0.0648 s before, over 30 runs, and rptest did not move by more than its own scatter.

A pin is committed when the region is made, so that the threads of a program that starts do not wait for steps. Nothing says which ends of which parts the program will use, so the pinned words are shared evenly between both ends of every part, rounded down to whole words. Each end is one step of exactly its share: the first step of an end brings at most an eighth of what its part holds, which is no more than the share, and a step that commits only its request does not look whether memory is locked. The pin is then charged at once where the system counts committed memory, and backed at once for a program that locked its future memory. An end that the system refuses is committed in steps later, like any other. On multi-node Linux systems, the shares are split only across NUMA nodes allowed by the CPU affinity of the thread that creates the region (clamped to half a part per end so the two ends never overlap), avoiding wasted commits or prefaulted pages on nodes that thread cannot run on. With `Config::prefault_pin`, every end that is committed, and every end where nothing needs committing as on macOS, is then backed with pages: its chunks, and the entries of the four bitmaps, the chunk map and the descriptors that describe them, so that neither the first claim there nor its bookkeeping takes a page fault. The pages of the metadata are rounded outward as the commit rounds them, so they stay inside what it made accessible. This comes after the advice on huge pages and NUMA nodes, so that the pages are of the size it asks for and the chunks come from the node of their part, and before the region is handed out, so that no other thread uses them. The metadata has no node of its own and comes from the node of the thread that creates the region. Populated shares are marked dirty, announced in the summary, and added to `Stats::resident`, so they count against the pin from creation and can be reclaimed if the region grows above the pin elsewhere.

The heap slots and the bin slots follow the same rules with a mark of their own, and their commits take the same turn. A thread that needs a slot beyond the mark commits as many slots again as are committed, each with its bin slots, which fill whole pages, and only the slot it needs if the system refuses that many. A program with one thread then commits one slot, and 64 threads that start at once share seven steps. The bin slots of a spare heap are committed when the heap is first borrowed, without a turn, since only the thread that holds the heap commits them. A thread whose heap cannot get that memory allocates from a spare heap, from one that has its bins if the system refuses them to another, and fails only if no spare has them.

macOS keeps the reservation writable from the start. It charges nothing for untouched memory and has no strict accounting to satisfy, and the allocator's logic is the same with a commit that does nothing. The tests run the protocol of Linux there too, and under Miri and loom against a record of what was committed that every use of a bitmap word, a descriptor or a map entry is checked against.

A few parts of the OS interface differ between the supported platforms, and the platform layer hides them.

| Operation    | Linux                                 | macOS                          |
| ------------ | ------------------------------------- | ------------------------------ |
| reserve      | mmap, PROT_NONE, MAP_NORESERVE        | mmap with MAP_NORESERVE        |
| commit       | mprotect to read-write, in steps      | not needed                     |
| huge pages   | madvise MADV_HUGEPAGE on one zone     | none, there is no THP          |
| small pages  | madvise MADV_NOHUGEPAGE where it pays | none                           |
| NUMA parts   | mbind with a preferred node           | none                           |
| populate     | MADV_POPULATE_WRITE, else touch       | touch every page               |
| lock         | mlock                                 | mlock                          |
| discard      | MADV_DONTNEED, reads back zeros       | MADV_FREE_REUSABLE, not zeroed |
| reuse        | nothing                               | MADV_FREE_REUSE                |

The reservation keeps `MAP_NORESERVE`. Strict overcommit ignores the flag, and under the default heuristic mode it lets a single step be larger than the machine's memory, as a single allocation always could be.

**Huge pages.** On Linux part of the region asks for transparent huge pages. A 2 MiB page needs one TLB entry where 4 KiB pages need 512, so programs whose working set is larger than the TLB covers stop paying for address translation, and a fresh huge page costs one page fault instead of 512. The cost is that memory is backed, and given back, 2 MiB at a time, so a huge page that is touched in one place is resident in all of it. The part of the region of each NUMA node is therefore split into two zones. The lower one uses small pages, and the upper one is a single range advised with `MADV_HUGEPAGE`. Memory goes to the huge-page zone when it will be used densely.

- A heap counts as big once the slabs it has filled and its count of blocks of whole chunks add up to 1 MiB. It stays big until they fall below 256 KiB, so that a heap whose size swings around the threshold keeps its zone. The count goes up where such a block is allocated and down where it is freed, which is what the heap holds unless blocks pass between heaps, as section 15 says.
- Single-chunk slabs of a big heap come from the huge-page zone. They fill quickly and pack next to each other.
- A slab of several chunks holds few large blocks and may stay mostly untouched, so it comes from the huge-page zone only once the heap has filled a slab of its class.
- A block of whole chunks prefers the huge-page zone when it spans 2 MiB or more, or when its heap is big and the request fills at least seven eighths of its rounded chunks. Smaller requests with larger unused tails, such as 64 KiB + 8 B rounded to 128 KiB, prefer the small-page zone so transparent huge pages do not back untouched tail pages with physical RAM.
- A process counts as big once its slabs and blocks of whole chunks take up 64 MiB. In a big process, a heap's slabs of any class it has filled come from the huge-page zone whatever the heap's size. Many threads that each use a little of a large heap would otherwise fault their slabs in a page at a time, all at once, while a small program never gets that far and keeps its footprint.

Only the huge-page zones ask for huge pages. On a system that hands them out unasked, with the setting `always`, the rest of the region asks not to get them. The bitmaps, the descriptors, the heap slots and the bin slots are touched a few bytes at a time, and a 2 MiB page under each touch made a program with 64 small objects hold 19 MiB. The small-page zones ask too, but only on such a system, because the request rules out every size of huge page, including the 64 KiB ones that suit a chunk. The chunk map is left to the system: one huge page of it serves the frees of 16 GiB of chunks. With `huge_pages(false)` the whole region asks for small pages.

![The part of each NUMA node split into a small-page zone and a huge-page zone, with the slabs and runs of a small heap and of a big heap placed in them](assets/zones.svg)

**Figure 4.** The two zones. Threads that each use a little memory never hold a huge page they barely touch, and a heap that fills huge pages gets them.

Section 10 explains how huge pages are kept whole once they are in use.

**NUMA.** On a machine with more than one NUMA node, the chunks are split into one contiguous part per node, and each part asks the kernel to prefer its node's memory. A heap takes its slabs from the part of the node its thread was running on when it claimed the heap, and borrows from the other parts only when its own is full. A thread's memory therefore sits on its own node without the allocator ever asking where it runs on the fast path.

The configuration decides how eager to be. `Commit::Lazy` touches nothing but a pin that asks to be prefaulted. `Commit::Populate` backs the chunks, the metadata that describes them and the heap slots before the first allocation, and backs the bin slots of a heap, about 281 KiB, when a thread first claims it, so that heaps nobody uses cost nothing. `Commit::Lock` pins all of it up front, the bin slots of every heap slot included, so that whether the region fits the limit on locked memory is known when the program starts and not when it spawns a thread. That is 281 KiB for each heap slot and spare heap, 1.1 GiB at the default of 4096 heaps, so a locked region should set `max_heaps` to what it needs. Either way the region is writable from the start and has nothing left to commit. With those modes a program gets TigerBeetle's posture directly. The memory is resident from the start and stays resident, because such a region never gives pages back, there are no page faults on the allocation path, and the capacity is a hard limit.

## 4. Chunks

The region is divided into 64 KiB chunks, and a bitmap has one bit per chunk. A set bit means the chunk belongs to a slab or to a huge allocation. This bitmap is the only shared structure on the path to fresh memory.

A request for a run of up to 64 chunks fits in one bitmap word. To find a run of three free chunks the allocator folds the word onto itself, which takes `log2(n)` steps, and every bit that survives is the start of a run. It then flips the run's bits with one compare-and-swap. If another thread changed the word first, the swap fails and returns the new word, and the search runs again on that.

![Folding a bitmap word to find runs of free chunks, then claiming one with a compare-and-swap, and rolling back a claim that spans words](assets/chunks.svg)

**Figure 5.** Claiming chunks. The fold finds every run start in a word with a few shifts and ANDs. The claim is one compare-and-swap. A run longer than a word claims whole words one at a time and gives them back if it loses.

Freeing a run is one `fetch_and` per word it touches. Neighbouring free chunks coalesce by being neighbours, because there is nothing to merge. Every transaction is a single atomic change to one word, which is the rule LLFree is built on[^llfree]. There is never a moment when a chunk belongs to nothing, so a concurrent search can never be told that the region is full while a place it may take is free. A run of up to 64 chunks lies within one bitmap word, and a longer one starts on a word.

Where a run goes matters for memory as much as for speed.

- Single chunks come from the low end of the region, starting at a hint so that threads spread over different words. Longer runs come from the high end. Long-lived small slabs then do not scatter through the address space and break up the room that large runs need.
- A bitmap word covers two 2 MiB huge pages. When a run fits in either half of a word, it goes to the half that is already fuller. Allocations pack into huge pages that are partly used and leave empty ones empty, where they can be given back whole. Temeraire's filler packs allocations into huge pages densely for the same reason[^temeraire], with a fuller placement policy than this local choice between two halves.
- A run of more than 64 chunks cannot be claimed with one atomic. It claims words in order and rolls back if it loses. That path is obstruction-free and not lock-free, which is acceptable because it only serves allocations over 4 MiB.

## 5. Size classes and slabs

A request of up to 64 KiB is rounded up to one of 87 size classes. Classes are 8 bytes apart from 16 to 128 bytes, as in TCMalloc and mimalloc[^tcmalloc][^mimalloc], so the many Rust values of three, five or seven words fill their blocks. Above 128 bytes there are eight classes per doubling, so rounding wastes at most one part in eight.

![Rounding waste across the size classes, with the three slab sizes shaded](assets/size-classes.svg)

**Figure 6.** Rounding waste by request size. Each dot is the worst request for one class. The two shaded bands show which slab size serves which blocks.

Each class is carved out of slabs, which are runs of chunks aligned to their own size. Bigger blocks get bigger slabs, so every slab holds at least eight blocks and the unusable tail is smaller than one block.

| Block size      | Slab        | Blocks per slab |
| --------------- | ----------- | --------------- |
| 16 B to 8 KiB   | 64 KiB (1)  | 8 to 4096       |
| 8 KiB to 64 KiB | 512 KiB (8) | 8 to 56         |

Alignment falls out of the geometry. A slab starts on a multiple of its own size and a block on a multiple of its size within the slab, so a block is aligned to the largest power of two that divides its size, and at least to 8 bytes. A request that asks for 16 bytes of alignment, which C's malloc always does, is rounded up to a multiple of 16 first. A request for more alignment is rounded up to a power of two at least that large. A request for more alignment than a chunk gets a run of whole chunks that starts on a multiple of its alignment. The run is at least two chunks long, so that a huge block always holds more than 64 KiB and a free that knows only the size, as C's does, tells it from a block of a slab. A run can be aligned to at most one bitmap word of 64 chunks, so the largest alignment supported is 4 MiB.

Anything above 64 KiB gets a run of whole chunks to itself, as jemalloc gives large requests extents of their own[^jemalloc]. A slab of such blocks would hold so few of them that one partly used slab per class and heap would cost more than rounding up to whole chunks does.

**Free blocks.** A slab's descriptor holds a bitmap with one bit per block, set while the block is free. Taking a block back sets its bit. A refill collects set bits a word at a time, lowest first, and a word whose bits are all set yields 64 blocks without a search. This is how jemalloc tracks the free regions of its slabs[^jemalloc]. Neither operation reads or writes the memory of a block. A list threaded through the free blocks would make a refill read each block to find the next, every read waiting on the one before, and make every free write into a block whose cache line may be cold or held by another core.

![A slab of blocks and its descriptor, with the free bitmap, the counters and the list links](assets/slab.svg)

**Figure 7.** Anatomy of a slab. The descriptor lives outside the slab and only the owning heap touches it. Blocks in a heap's bins, in messages on their way home, or in the program's hands all count as in use.

A block's index in its slab is its offset divided by the block size. The class sizes are not powers of two, so the division is a multiplication by a precomputed reciprocal and a shift, which is exact for every offset in a slab. jemalloc divides by its bin sizes the same way[^jemalloc-div].

**Reuse across classes.** A slab whose blocks are all free returns its chunks to the bitmap, and any slab can then become any class. The uniform slab pool echoes jwmalloc[^jwmalloc].

![A burst of two block sizes, then the small blocks die and their chunks become slabs of other classes](assets/reuse.svg)

**Figure 8.** Reuse across classes. An allocator that keeps a free list per size class cannot do this, because a freed 64 byte block cannot serve a 4 KiB request. Here the only memory that is ever free for reuse is a whole slab.

Each class keeps one empty slab, so that a loop that allocates and frees one block does not move a slab in and out of the bitmap.

## 6. Heaps and the fast path

A heap is a thread's private view of the region. For each size class it keeps a **bin**, which is a stack of pointers to free blocks, and a list of the slabs it owns that have room. A slab with no free block is on no list.

![The bins of a heap as stacks of pointers, how a pop and a push work, and how a refill fills a bin from a slab's bitmap](assets/bins.svg)

**Figure 9.** A heap's bins. Allocating pops the top pointer and freeing pushes one. An empty bin is refilled to half from the front slab's bitmap, and a full bin gives its older half back.

The fast path of an allocation is a table lookup for the bin and a pop. The fast path of a free is one load from the chunk map, whose entry names the owning heap and the bin, and a push. Neither uses an atomic instruction or touches the block, and in the C library on x86-64 malloc compiles to 19 instructions and free to 30, with no stack frame and with jumps to the slow paths. A free reads where the chunk map is from the allocator's static, not from the heap, so that its load of the map entry does not wait for the thread-local load. The bins are the thread caches of jemalloc and the per-CPU arrays of TCMalloc[^jemalloc][^tcmalloc]. Because a bin is a stack, a block that was just freed is the next one handed out, while it is still in the cache.

Each bin is a range of pointer slots in the region, with its top pointer kept next to the bin's two limits. Whether the bin is empty or full is a comparison of the low 16 bits of the top pointer with a limit, because a bin spans at most 16 KiB. The thread finds its heap in one thread-local load. On Apple silicon it reads the slot straight from the thread's key table through the thread pointer register, which is the load that the system's own lookup does, without the call. Creating the key stores a marker through the public interface and reads it back through the register, and the key is refused if the two disagree, so a change in the operating system's layout shows up as a failed allocation and not as corruption. Elsewhere the heap pointer sits in an ordinary thread-local.

**Refills and flushes.** An empty bin first looks at the heap's inbox, where other threads send blocks home, and then fills half its capacity from the front slab with room. Blocks come out of each slab in address order, and the bin hands them out in the same order, so a run of allocations walks memory upwards. A slab that runs out leaves the list, and goes to its back when a block comes home. A full bin gives back its older half, and blocks that follow each other in one slab go back with one look at the slab and one write per bitmap word.

**Spilled batches.** A bin that overflows at its largest capacity, for a class the heap also refills, does not give its older blocks back to their slabs. It copies up to 510 of them into a batch, a 4 KiB block of the heap's own that holds pointers, and keeps the batch on a list for the class. A refill of that class that finds nothing in the inbox copies the newest batch back into the bin before it goes to a slab. A program that allocates and frees a class in waves bigger than the bin then moves pointers in bulk, where it would return every block to its slab's bitmap and collect it again. The batches of a heap hold at most 1 MiB of blocks. A burst that outgrows that is not one a refill takes back, and its batches would keep a few blocks of every slab it freed in use, so the class's batches go back to their slabs and the class spills again only after its next refill. A batch nobody takes back goes to the slabs at the heap's next maintenance step. Messages and batches themselves never spill.

**Sizing.** A bin starts with room for about 32 KiB of blocks of its class, at least 8 and at most 128 pointers, and a bin for a class above 8 KiB with room for about 64 KiB, between 1 and 8 pointers. When a class alternates between running dry and overflowing, which is a sign that its bursts are bigger than the bin, the bin doubles, up to 2048 pointers for classes of up to 64 bytes and about 128 KiB of blocks for the others, within a budget of 2 MiB for the whole heap. A bin that has not missed for a while is halved again. This is how TCMalloc sizes its per-CPU caches[^tcmalloc]. A program that builds and drops trees of a few thousand nodes then keeps them all in the bin, and a quiet class holds little.

**Heap lifetime.** A heap is a slot in the region and not a property of a thread. When a thread exits, its heap empties its bins and outboxes and goes back to the pool with all its slabs, and the next thread to start takes it. A thread that is about to go quiet can call `Mailloc::flush_thread` to hand back what its heap keeps, as jemalloc's thread cache flush does.

**Threads without a heap.** The global allocator's region has spare heaps past `max_heaps` that no thread binds, four per online CPU and between 8 and 1024, so that the threads that run at once seldom find every spare held. A thread that finds every heap taken, or that runs destructors after its own heap went back at exit, borrows a spare for each allocation. The borrow is a compare-and-swap on the slot's claim, the allocation runs on the spare as it would on a bound heap, and a store releases the slot. A spare keeps its bins and slabs from one borrower to the next. A thread asks first for the spare it had last, and for its first borrow for one picked from the address of its thread-local storage, so that threads sharing the spares spread over them. A borrower that finds every spare taken spins for a moment and then yields. Its frees go home through the region without a heap, as a free from an exiting thread does. A count of the free heap slots tells such a thread in one load that none is free, where a pass over the slots would cost a cache miss for each of 4096, and the thread binds a heap of its own on a call that finds one free. `trim` empties the spares along with the idle heaps.

## 7. Freeing from another thread

A free reads the chunk map entry of the block, which names the heap that owns its slab. If that is the calling thread's heap, the block goes into the bin. Otherwise there are two cases.

**Small blocks that own their cache lines.** If the class size is a multiple of the cache line, 64 bytes on x86-64 and 128 bytes on Apple silicon, and at most 256 bytes, the block goes into the freeing thread's own bin and can be handed out again there. The block cannot share a line with any other block, because blocks start at multiples of their size. A thread that reuses it therefore never writes next to a block that its owner still uses, which is the false sharing that Hoard's rule of returning blocks to their owner exists to prevent[^hoard]. jemalloc and TCMalloc reuse any freed block in the freeing thread[^jemalloc][^tcmalloc]. mailloc does so only for these few lines, because a larger block costs more where it was freed than at home. Its owner wrote it and probably still holds its lines, and a thread on another core that reuses it pulls every line it writes across the interconnect. On a machine with several L3 caches, keeping blocks of up to 8 KiB where they were freed halved the throughput of a benchmark that allocates on one core and frees on another.

**Every other block goes home.** It is appended to an outbox for its owner. A heap keeps 32 outboxes, chosen by the owner's id, so up to 32 destinations fill messages side by side. When a bin gives back blocks that belong to another heap, the blocks that follow and have the same owner go into its outbox together, one copy per message, and blocks of one slab need no second look at the chunk map because slabs are aligned to their size. A message is a 512-byte block of the sender's own that holds 62 pointers. When it is full, holds 64 KiB of blocks, or must make room for another destination, the sender pushes it onto the owner's inbox with one compare-and-swap. A message with a single block sends the block itself instead, tagged in its link. snmalloc returns remote frees to their owner the same way, as messages batched per destination[^snmalloc]. A message itself is kept by the heap that reads it, whatever its size, because that heap has just read its lines and reuses it for messages of its own. A heap that is read while no thread holds it is the exception: a spare heap keeps the message only if its bin has room and otherwise sends it home on its own, and any other heap is emptied, as a flush empties it, and sends every message home on its own.

![A consumer thread sends blocks to the producer that owns them. The blocks go into an outbox message, the message goes onto the producer's inbox with one compare-and-swap, and the producer files the pointers into its bins](assets/messages.svg)

**Figure 10.** A remote free. The sender writes only pointers, into memory it owns. The owner reads only the message, and files the pointers into its bins without touching the blocks. A block that travels alone is the one exception, because its link is written into the block itself.

The messages carry pointers and are not lists threaded through the blocks. A list would make the sender write into each freed block, whose cache line usually sits in the owner's core, and the owner would then read every block in turn to find the next. With messages, the only memory that moves between cores is the message itself, one line per eight blocks.

The inbox is a stack that any thread pushes onto and that only its owner empties, with one swap. Nothing is ever popped by anyone else, so the stack cannot suffer the ABA problem. The owner reads it when a bin runs dry, which is when it needs blocks, and also when a bin overflows and before it starts a message of its own, so that a thread that only frees still gets its messages back. It files each pointer into its bin, or into its slab if the bin is full. A message records the class of its blocks while they are all of one class, and the owner then copies as many as fit into the bin at once. Otherwise the chunk map tells it the class of each block. The message itself is then freed like any other block, except in a spare heap that is read for nobody, which keeps the message if its bin has room and otherwise sends it home on its own, and in a heap that is emptied, which sends it home on its own.

Two properties make this safe. A block in a message still counts as in use in its slab, so the slab cannot be released and its chunk map entry cannot change while the block is on its way. And a heap slot outlives its threads. A heap whose thread has exited keeps its inbox.

Mail to a heap that nobody holds has no reader, and its blocks would keep their slabs in use until a thread claimed the slot, which in a program whose producer threads come and go is memory that never comes back: 64 MiB in one test. So that mail always has someone who answers for it, the head of the inbox carries a mark while a thread holds the heap. The mark and the mail are one atomic word, and a claim, a release and a push each change it with a compare-and-swap, so they happen in one order and a sender learns from the swap it makes anyway whether the heap was held.

- A sender that pushed onto an inbox without the mark posted to a heap that nobody held. It borrows the heap for a moment and gives the blocks in its inbox back to their slabs, or files them into the bins of a spare heap, which keeps its bins from one borrower to the next.
- A sender that saw the mark posted before the holder let go. The holder either reads the mail as usual, or finds it in the word it swaps to clear the mark as it lets go, and reads it then.

A heap that nobody holds therefore has no mail, except for the moment in which a thread is on its way to read it. Asking the claim flag after the push instead would cost a second touch of a cache line that the owner is busy with, and could miss a holder that lets go between the push and the look.

## 8. Reallocation

A small block keeps its place when the new size fits in it and wastes at most half of it, which is the rule mimalloc uses[^mimalloc]. A free takes the class from the chunk map and not from the layout, so a block that a realloc kept is still freed as what it is. A block of whole chunks that shrinks gives back the chunks past its new end, and one that grows claims the chunks right after it if they are free. Everything else is a new block and a copy.

A heap keeps up to four freed blocks of whole chunks of at most 8 MiB, still claimed in the chunk bitmap, and hands one out again to the next compatible request of the same size (sparse sub-2 MiB requests skip cached runs that touch a huge-page zone unless a probe of their preferred small-page zone finds no immediately free run). On direct cache hits, a program that frees and allocates big buffers in a loop skips the bitmap's atomics and the purge clock. Blocks nobody asks for go back at the heap's next maintenance steps, and a flush returns them at once.

## 9. Zeroed memory

`calloc` and `alloc_zeroed` must return zeros, and clearing memory that already reads as zeros writes every byte for nothing. The kernel hands out fresh pages full of zeros, and on Linux pages given back with `MADV_DONTNEED` come back as zeros too, so the allocator keeps track of what it has not used since, as mimalloc and jemalloc do[^mimalloc][^jemalloc].

- A run of chunks reads as zeros if none of its chunks was used since it was fresh or, on Linux, since it was given back. The bitmap of chunks freed since their last purge, which section 10 describes, already says which chunks were used, so a claim reads it before it forgets which chunks were purged.
- A slab set up on such a run remembers the index from which its blocks have never been handed out. A zeroed request whose bin is empty takes its block straight from the slab, and a block beyond that index needs no clearing.
- A block in a bin may have been used, so a zeroed request that a bin can serve clears it while it is likely still in the cache. Blocks under 1 KiB are cleared without asking, which costs less than finding out.

## 10. Giving memory back

A program that frees a gigabyte and then runs for a month should not keep the gigabyte. The allocator hands free chunks back to the operating system on a clock, and it needs three small pieces of state to do that safely.

Every bitmap word has a timestamp, which is the latest time that a chunk in it was freed. A second bitmap marks the chunks that were freed since they were last given back. A third marks the chunks whose pages are already gone. The clock runs from paths that are slow anyway, which are refills, slab releases and huge frees, and from allocations of more than 8 KiB, which check a flag, so that a program that goes quiet after a burst and lives off its bins still gives the burst's memory back. When it is due, and a flag says that some chunk may be waiting, one thread makes a pass. A word whose newest free is at least 10 ms old has its idle chunks claimed with a compare-and-swap on the used word, the same operation that allocation uses, so a chunk in use can never be handed to the kernel. The pass advises the kernel about each claimed run, marks it as given back, and releases it. A program that stays quiet pays nothing, and a busy one pays a clock read now and then.

**A pass costs what is dirty.** A pass does not walk the bitmap. A summary has one bit for every bitmap word, set by every free of a chunk in that word, and a second level above it has one bit for every 64 bits of the first. A pass visits the words whose bits are set and no others, so its cost follows the memory there is to give back and not the size of the region. mimalloc summarizes the bitmaps of its arenas the same way[^mimalloc]. Every allocator this one learned from keeps the cost of purging in proportion to the pending work: jemalloc walks a list of dirty extents, TCMalloc and Go keep an index of what can be released, and none walks its reserved range.

The summary must not lose a word, and two rules see to that.

- **A free always sets the bits**, after it has cleared the used bits, without looking at them first. A free that skipped a bit it saw set could be looking at a bit that a pass is about to clear.
- **A pass takes a bit before it reads the word the bit stands for**, and sets it again if it leaves anything behind: chunks that are too young, chunks whose pages the kernel kept, and words it had no time for.

The free and the pass both write the same atomic, so one of them sees the other. If the free comes second, its bit stays for the next pass. If the pass's take comes second, it acquires what the free released, and reads the word as the free left it. A claim of several words that fails gives back chunks it held for a moment, and a pass that saw them in use meanwhile has dropped their words, so the claim announces them again.

**A pass is bounded.** A pass that an allocating thread runs stops after 1 ms and leaves the rest to the next tick, as PartitionAlloc bounds each round of its periodic reclaim. It always finishes the word it is on, so it makes progress, and the next pass starts where it stopped, so no word waits behind the others for ever. A program that would rather not spend any allocation's time on this calls `maintain` from a thread or a task of its own, which makes a pass with no bound, and with `Purge::Manual` the allocating threads leave the clock to it altogether. TCMalloc, jemalloc and Go all release memory from a background thread for the same reason.

In the huge-page zone, a pass only takes a 2 MiB page whose 32 chunks are all free. Giving back part of a huge page would split it into small pages and lose the TLB reach it was there for. Temeraire releases whole huge pages for the same reason[^temeraire], and mimalloc's default on Linux is to purge no less than 2 MiB[^mimalloc-thp]. The placement rule of section 4 is what makes whole pages come free, because allocations crowd into pages that are already in use. The small-page zone gives chunks back one at a time. In the huge-page zone a word also waits ten times as long, 100 ms, before its pages go back. A huge page that is given back and used again costs a fault that clears 2 MiB, which a program that frees and allocates big blocks in turn would otherwise pay every time. jemalloc lets dirty pages decay over seconds for the same reason[^jemalloc].

The delays are fixed. TCMalloc's adaptive subrelease holds memory back while recent demand says it will be wanted again[^temeraire], and the same question was put to this allocator by making both delays ten times longer. On the development suite no workload got faster by more than the noise of the measurement, the memory held after a burst grew from 11 MiB to 263 MiB, and the memory held across phases of a changing load grew by 8%. Chunks are freed and claimed again in bitmap words that stay busy, and a busy word is never purged, so the short delay already spares the memory that is in demand.

The next claim of a purged chunk has to know. Allocation checks the given-back bitmap for the run it just claimed and, on macOS, tells the kernel that the pages are in use again. macOS has two ways to give pages back. The lazy one leaves them in the process's footprint until the system is short of memory. The reusable one takes them out of the footprint at once, and wants a matching call before reuse so that the accounting is right. Linux needs no second call, because discarded pages come back as zeros.

One pass runs at a time. A lock that a pass only ever tries to take keeps a second thread whose clock came due, or a `trim`, from walking the same chunks, and a pass that finds it taken leaves the work to the holder.

A pass makes free chunks look allocated while it holds them, one bitmap word at a time, for as long as the kernel takes to unmap them. If a pass holds the only free chunks, an allocation that looks at the bitmap would fail although memory is free. The allocator therefore does not report that the region is full until it has looked again with no pass holding chunks during the attempt. A counter tells it: a pass makes the counter odd before it claims the chunks of a word and even after it has let them go, so an attempt was not beaten by a pass if the counter was even before it and is unchanged after it. A claim that was beaten pauses a few times and then yields the processor, in case the pass was descheduled. A claim that fails because the chunks are simply in use returns at once, pass or no pass.

**A pin is a count.** A program that knows how much memory it will hold can pin it with `Config::pin` under `Commit::Lazy` (with either `Capacity::Auto` or `Capacity::Fixed`), as mimalloc takes a reservation that it never purges. The region then gives nothing back while it holds no more than the pin. What it holds is a count of chunks, those in use and those freed and not given back since, and not a range of addresses, because where a program's memory lies depends on its NUMA nodes, on the two zones and on whether it takes single chunks or runs. A claim adds the chunks that were fresh or given back, and a pass takes off the chunks whose pages it gives back. A pass reads the count before it starts, before every run it gives back and after every word, and goes on only while the count is more than the pin and one bitmap word. A run is at most a word, so no pass takes the count below the pin. A pass that stops there does not ask for another one, so the chunks that stay do not keep the clock running. The next free of chunks starts the clock again, as every free does, which means that memory that was free while the region was at its pin goes back after the next free of chunks, `maintain` or `trim` that finds the region holding more. `Stats::resident` is the count. A pin with `Config::prefault_pin` is also backed with pages when the region is made, as section 3 describes. Populated shares are marked dirty and counted in `Stats::resident` from creation, so they stay warm while the region is at or below its pin and are reclaimed like any other idle dirty chunks if allocations elsewhere push the region above the pin.

`trim` is the explicit version. It empties every heap that no thread holds, then makes a pass that does not wait for chunks to age and has no bound on its time. Like any pass, it takes only chunks that were used since their pages last went back or that a prefaulted pin backed, because the others hold no pages, and only whole huge pages in the huge-page zone.

Some regions keep their pages. One backed up front with `Commit::Populate` or `Commit::Lock` asked to stay resident, so its clock never runs and `trim` only empties heaps. The kernel also refuses to discard pages that are locked in memory, which happens when a program pins its memory with `mlockall`, and those pages keep their contents. A chunk is recorded as given back only when the kernel took its pages, so a zeroed request never trusts a refused run to read as zeros. The kernel's answer for locked pages makes the region keep its pages from then on, since asking again would only be refused again. Any other refusal may pass, so those chunks stay marked for a later pass.

## 11. Metrics

With the `mailloc-metrics` feature, every heap counts what it does, and `Mailloc::metrics` or `Region::metrics` sums the counts into a snapshot. For each size class it has the blocks allocated and freed and the slabs held, from which the live bytes and the share of the class's slabs in use follow. It also counts refills, slabs taken and given back, blocks sent home and the messages that carried them, reads of the inbox, huge blocks and the requests the heap's cache of them served, bins that grew and shrank, zeroed requests served from fresh memory, and the work of the purge clock. The snapshot prints as a report, and the C library prints it at exit when `MAILLOC_SHOW_METRICS` is set, as mimalloc does with `MIMALLOC_SHOW_STATS`.

The counters follow the per-thread statistics of TCMalloc and jemalloc. Only the heap's own thread writes them, with a relaxed load and a relaxed store, which compiles to an ordinary add with no locked instruction and no cache line that another core writes. The allocation and free counts sit next to the bin they count, on a line the fast path touches anyway, and everything else is counted on slow paths. A snapshot reads only the counters, never state that another thread owns, so it can be taken while the program runs. Without the feature none of it is compiled.

## 12. Invariants

The lock-free parts of the allocator rest on a short list of rules. Each is stated where the code that keeps it lives, and the models and tests of the next section check them.

**Safety.** These hold at every moment, for every interleaving.

| | Invariant | How it is kept |
|---|---|---|
| S1 | A mark of the commit frontier only describes memory whose commits all succeeded | The mark is published after the last system call for its range returned, with an atomic maximum. The kernel makes a commit visible to every thread, so what matters is the order in each thread: commit, then publish, and read the mark, then use. The mark is also written with a release and read with an acquire, which is a precaution that no model checks |
| S2 | Committed memory stays committed | Nothing a mark covers is ever made inaccessible or mapped over |
| S3 | A chunk is claimed only after its memory is committed | The claiming thread reads marks that cover the whole run before its compare-and-swap, so every chunk in use, and every bitmap word, descriptor and map entry a free or a lookup of a valid pointer touches, is committed |
| S4 | A bitmap word is read only when it is committed | A search treats words beyond the marks as free without loading them, a free reads the words of chunks it holds, and a purge pass reads the words the summary names, which only ever names words with a chunk that was in use |
| S5 | Newly committed metadata is zero | The reservation is never written or advised to keep contents before it is committed |
| S6 | Who owns a chunk is decided by the compare-and-swap on its bitmap word and nothing else | A commit changes no contents, so commits that overlap, or share a page at their edges, cannot hand a chunk to two threads |
| S7 | A chunk in use is never given back to the system | A purge pass claims chunks with the same compare-and-swap before it discards their pages |
| S8 | A heap's slot and its bin slots are committed before the heap writes them | The slot and its bin slots are committed before a claim looks at the slot, and the bin slots of a spare heap before the borrow that found them unused sets up its bins. A borrow that cannot get them gives the slot up and takes a spare that has them |
| S9 | A step the kernel refused leaves the allocator as it was | The mark is not published, the claim is not made, and metadata is committed first so that what the kernel keeps charged is small, apart from the one page that a step looks at to see whether memory is locked |

**Liveness.** These say that work is not lost and nobody waits for ever.

| | Invariant | How it is kept |
|---|---|---|
| L1 | Every free chunk whose pages could go back is visited by a later purge pass, unless the region holds no more than its pin and one bitmap word by then | A free sets its summary bits after it clears the used bits, always. A pass takes a bit before it reads the word and sets it again if it leaves anything. A claim that rolls back announces the words it gives back, and the region sets the flag that starts the next pass after every claim that can have rolled back, as it does after a free. A pass that leaves chunks waiting, or stops early, sets it too, unless it stopped at the pin: the words keep their summary bits, and the next free sets the flag |
| L2 | A request fails only if no run is free in committed memory and the kernel refused the smallest step that would commit one, or no run is free at all. A run of up to 64 chunks counts only within one bitmap word, and a longer one only from the start of a word and, after a refused step, only in committed memory | The search covers the whole region, a refused step is retried at the size of the request, and for a run within one bitmap word then at the one word next to a mark (plus a smaller partial final word if the run fits in it). A claim that a purge pass may have beaten looks again. After a refusal the search passes over the remaining uncommitted memory at once, so a request that fails costs what is committed and not what is reserved |
| L3 | Except in the child of a fork that has the process id of the holder it inherited, which the limits name, a thread waits for a commit only while a thread of its own process is making one, and stops when the memory it needs is committed | Commits take turns through one word, which is given back after the system calls of one step. A thread that waits reads the marks between its looks at the turn. The turn is not fair, so a waiter can see several steps of other threads go by. The word names the holder's process id, and a process with another id takes over a turn that a fork left behind |
| L4 | A thread waits for a purge pass only while the pass holds chunks, one bitmap word at a time | The hold counter is odd exactly then, and a claim that fails with the counter even and unchanged returns at once |
| L5 | One pass runs at a time, and a pass that stops goes on later after the word it stopped at, so that a word the kernel keeps refusing does not hold up the others | Passes take a try-lock, and only its holder moves the cursor, which names a bitmap word |
| L6 | The child of a fork does not wait for a thread of its parent, with the exceptions that the limits name | For the global allocator, one thread at a time is between its handler before a fork and its handler after it. The handler before the fork holds the purge lock of every region it finds, and no pass starts in a region that is published later while the fork is under way, so the copy has no pass in progress and an even hold count. The turn to commit names its process id, and a turn that names another id is taken over. A region that is being created names the id of the process that creates it, and a process with another id takes that over too |

The rules about memory order follow from these. Publishing a mark and reading it are a release and an acquire. A reader may see an old mark, which only describes less than is committed. The marks of the two ends of a part are independent, and nothing requires the low one to stay below the high one: they meet or cross when the part is all committed.

## 13. How it is checked

Concurrency bugs hide from tests that pass, so the allocator is checked in several independent ways.

| Tool                 | What it covers                                                                                        |
| -------------------- | ----------------------------------------------------------------------------------------------------- |
| loom                 | The interleavings of the chunk bitmap, commits and the marks of the frontier, a purge pass with its summary and counter, heap claims, borrows, inbox pushes. loom 0.7 looks at one earlier access to decide whether to run an access ahead of it, and a thread that loads an atomic before it stores to it, as every compare-and-swap loop does, hides the loads that other threads made before: models passed that had run once. The allocator's atomics give loom what it needs to find those orders (`sync.rs`), which was checked against every interleaving of a few hundred small programs. The models that take minutes that way run in every interleaving with at most two or three preemptions. Each model was run against the code with the step it stands for weakened, and fails then, except the two of steps from both ends of a part, for which no such change was found |
| commit record        | In every unit test, model and fuzz run, each use of a bitmap word, a descriptor or a map entry through the region and the bitmap is checked against a record of what was committed, which can also refuse commits as the kernel does. The record stands in for the kernel, so the models check the order of events, that nothing is used before its commit has returned, and not the memory ordering of the marks. Under loom the record has an atomic of loom's for every word, so that loom runs each use of a word on both sides of its commit |
| Miri                 | The unit tests of every module but the global allocator's, under strict provenance, on the portable thread lookup |
| fuzzing              | Random operation sequences against a model, with commits that are refused at random, and a validator that checks every structure after a step |
| unit tests           | Every module, including a causal test for each bug found, with line coverage reported to Codecov. On Linux one runs under a limit on the process's data, and elsewhere the regions under test commit in steps as on Linux |
| benchmarks           | Sixteen threads starting at once, and a fresh process for every workload                               |
| preloaded C programs | mimalloc-bench's programs run with debug assertions on, many times over, to catch rare interleavings   |
| independent review   | Every change, read-only, by a second model that writes its own reproductions                           |

After every few operations the test harness walks every slab of every heap and checks that each bitmap agrees with its counter, that every slab is on the list its occupancy calls for, and that every pointer in a bin, an outbox, a message or an inbox is a block of the right class that is not free in its slab and appears nowhere else. A bin may hold another heap's block only if its class allows reuse. Several heaps are driven from one thread, which makes cross-heap frees deterministic, so a failing fuzz input replays as a unit test. The real global allocator is also exercised end to end. The integration test binary runs the standard test harness on top of mailloc, with producer and consumer threads and a few thousand short-lived threads.

As for memory ordering, a chunk claim is an `Acquire` compare-and-swap, and a free is a `Release` `fetch_and`. A purge pass claims with `AcqRel`, so a thread that finds a chunk missing because of a pass also sees the counter of that pass. A free sets its summary bits with `Release` after it clears the used bits, and a pass takes them with `Acquire`. An inbox push is a `Release` compare-and-swap and the owner's swap is an `Acquire`, which carries the sender's writes, the message and everything the program wrote into the blocks, to the owner. The chunk map is written when a slab starts and read with relaxed loads, because every thread that frees a block got it through some synchronisation of its own that carries the write along.

## 14. Where it wins, and what it costs

The design spends a little memory and some bookkeeping to keep three things cheap, which are the common allocation and free, memory that moves between threads, and memory that has to come back.

**The common path does almost nothing.** An allocation is a table lookup and a pop, and a free is one load from a dense, read-mostly map and a push. Neither uses an atomic instruction, and neither reads or writes the block. A freed block is the next one handed out, so a program that allocates and frees in a loop works in a few cache lines.

**Memory that moves between threads does not drag cache lines with it.** A block freed on another core in a batch is never written by the freeing thread and never walked by the owner. Only the messages travel, one line for every eight blocks. A block that has to travel alone, because it is large, the outbox holds nothing else for its owner, or the freeing thread has no heap, carries its own link. Small blocks that cannot share a line are reused where they are freed, and larger ones go back to the cache that wrote them.

**Scattered frees stay cheap.** A free that lands in a cold part of memory costs a bitmap bit and not a write into the block, and a refill hands out a slab's free blocks in address order whatever order they came back in. Programs that free large structures in random order, and then build new ones, get memory that is laid out for them again.

**Memory comes back.** Any empty slab can serve any class, idle chunks go back to the system on a clock, down to what the program pinned, at a cost that follows what there is to give back, and in the huge-page zone they go back in whole huge pages that the placement rule keeps whole. A fixed capacity is a hard limit, and with `Commit::Lock` the allocator never takes a page fault at all.

**The size of the address space is nobody's problem.** A program that does not size the region gets one that it cannot fill, and on Linux pays for it in neither commit charge, locked memory nor core dumps, because only what it has used is ever made accessible.

**Locality is kept without asking.** Huge pages widen the reach of the TLB for heaps that fill them, blocks that the owner wrote go back to the owner, and on a machine with several NUMA nodes a heap takes its memory from its own node. None of it costs anything on the fast path.

These are the costs.

- **Metadata.** The free bitmaps make a slab descriptor 640 bytes, so metadata is about 1% of the managed memory instead of a fraction of that, and every heap slot reserves about 280 KiB of address space for bin slots, spare heaps included. All of it is address space until it is used, unless `Commit::Lock` pins the region or `prefault` backs a pin, but a small region with the default 4096 heaps still reserves more for bins than for blocks, so small regions should set `max_heaps` to what they need. The summary of the purge pass is the one array whose size follows the capacity and that is usable from the start: 520 KiB for the 16 TiB default, of which a program touches the few pages its frees land in.
- **Bursts larger than a bin.** A block that overflows a bin goes back to its slab and comes out again on the next refill, one bitmap operation each way, where a list would move a whole chain at once. Bins that keep overflowing grow to make this rare, within a budget.
- **Most remote frees go home.** Except for small blocks that own their lines, the freeing thread cannot keep a block, so a producer and a consumer pay one message per batch, and blocks wait in an outbox until it fills, is needed for another destination, or is flushed.
- **Per-thread caches hold memory.** A heap's bins and outboxes keep blocks that other threads cannot use until the heap flushes them, and a thread that goes quiet keeps them until it exits or calls `flush_thread`.
- **Huge pages raise the floor for big heaps.** In the huge-page zone memory is backed and returned 2 MiB at a time, so a heap past the threshold can hold up to a few huge pages that are partly empty.

## 15. Limits

- Alignments above 4 MiB are refused. A request aligned to more than 64 KiB takes a run of whole chunks of its own, at least 128 KiB, whatever its size.
- Threads past `max_heaps` share the spare heaps, four per online CPU and at most 1024, one call at a time. They do not fail, but each call costs a few times what it costs a thread with a heap of its own, and more of them allocating at once than there are spares wait on each other, so `max_heaps` should still cover the threads a program runs at once.
- Allocations over 4 MiB claim several bitmap words and are obstruction-free, not lock-free. Once the kernel refuses to commit the first place such a request tries, it is not tried in another place that is not committed.
- A search for a run of chunks starts at the top of a part and reads the bitmap word of every run above the first place with room, about a quarter of a nanosecond for each on the machines measured. A heap of 40 GiB of 40 KiB blocks pays about 700 ns per block for that, against 40 ns for a small one. Searching from the newest committed memory instead removes the cost and was measured and dropped, because it hands out fresh memory before the holes that frees leave, which cost a 2 GiB heap under random replacement 5%.
- Blocks of one class start a multiple of their size apart. Where that size is a multiple of 4 KiB, the same offset of every block of the class falls on one set of the first-level cache, and on few sets where it is a multiple of 1 KiB. A program that touches the same offset of thousands of such blocks in turn then misses the cache at each. The workload `many vectors` of the development suite, in which 2048 vectors grow in step, runs at 139 million pushes a second, and at 1395 million with the blocks of 1 KiB and more spaced one cache line further apart than their size. The system allocator runs it at 809 million, because the 16 bytes it keeps before each block space its blocks that way. Spacing was measured and dropped: a block would be aligned to a cache line and not to its size, a slab of 8 KiB blocks would hold seven of them, the 2 GiB heap of `churn large set` touched 6% more memory and ran 9% slower, and no held-out Rust program gained.
- The capacity is a hard limit, whoever chose it. A purge pass makes the chunks of one bitmap word look allocated while it gives their pages back, so a request that needs those chunks waits for it to let them go. It does not fail.
- A program that locks the memory it already has, with `mlockall(MCL_CURRENT)`, under a finite limit on locked memory needs a fixed capacity below that limit. The kernel counts every mapping in full for that call, accessible or not, and no sizing by the allocator can know that the call is coming.
- A pin counts chunks, not pages and not places. A chunk in use counts whether or not the program has touched it, the memory committed for the pin lies at the ends of every part and is backed only as it is used unless `prefault` asks, and up to 4 MiB above the pin stay with it.
- Address space is never returned, and on Linux neither is commit charge: memory that was committed stays committed, so under strict overcommit the charge follows the peak of the heap and not its current size. The pages themselves still go back.
- The parts of the region are fixed fractions of it. Each NUMA node has a part, split in two zones on Linux, and a block of up to about a zone fits in its own part, while a larger one needs free chunks of the parts next to it.
- A heap holds blocks in its bins and outboxes until it needs them, fills a message, or is flushed. A thread that goes quiet keeps them until it exits or calls `flush_thread`. The bins of one heap hold at most their initial capacity plus 2 MiB.
- Each heap keeps up to 16 MiB of freed blocks of whole chunks for reuse until its maintenance steps or a flush return them. Sparse sub-2 MiB requests skip cached blocks that touch a huge-page zone unless their preferred small-page zone has no room. A thread that only allocates such blocks never runs maintenance, so only a flush, its exit, or a full-cache swap on a sized sparse small-zone free returns them.
- Memory in a slab that is only partly free is never returned, and in the huge-page zone neither is a huge page that is partly in use.
- A heap picks its zone from its own size and its classes' use, not from how much of each page it touches, so a big heap can still hold a few huge pages it barely uses.
- A heap's count of blocks of whole chunks goes up where a block is allocated or grows in place and down where it is freed or shrinks in place, never below zero, and starts at zero when a thread claims the heap. It is exact for a heap that frees what it allocates. A heap keeps counting a block that another heap, or a thread without a heap, frees, so it can stay big while it holds none until a thread claims its slot again. A heap that frees the blocks of others counts too little, and can count as small while it holds big blocks. A spare heap keeps its count across borrows.
- A zeroed request that a bin serves always writes zeros, even when the block happens to be fresh.
- The NUMA parts are fixed when the region is created, and a heap keeps the node of the CPU its thread first ran on.
- A fork copies the region as it is. The global allocator has handlers that `pthread_atfork` registers: the one before the fork waits for the purge pass that is running and holds the purge lock of every region of the process, and the ones after it, in the parent and in the child, give the locks back. The child therefore has no pass in progress, no chunks that a pass held and an even hold count, and it purges, trims and fails a claim as its parent does. The handler does not take the turn to commit: the child takes over a turn that names its parent, unless the two have the same process id, and a thread that kept the turn through the fork would wait for itself if another fork handler of the program allocated memory that has to be committed first. Nothing that allocates waits for the purge lock, so such a handler is safe.
- The handlers are registered when the program, or the library that holds the allocator, is loaded, by a function that the loader calls, and never from an allocation. `pthread_atfork` may allocate, and a program's own fork handler may be the first thing to use an allocator: registering from there ends the process on macOS, whose library holds a lock around the handlers, and would wait for that lock without end with musl. Handlers that are registered this early run last before a fork and first after it, so the program's handlers find no lock held.
- One fork at a time is between the handler before it and the handler after it. glibc runs the handlers of forks that two threads make at once side by side, and the second would otherwise replace the record of what the first had paused, and the first give back locks that the second held. A region that is published while a fork is under way is one whose purge lock that fork does not hold, so a purge pass looks whether a fork is under way before it takes the purge lock, and does not start if one is. That is enough because a region joins the list of regions and is published in one step, under a lock that a fork also holds while it reads the list: a region that the fork did not find was published after the fork began, so every thread that makes a pass in it finds the fork under way. The lock is held for a few instructions and whoever holds it waits for nothing. It names the process id of its holder, as the turn to commit does, so the child of a fork with another id takes it over from a thread of its parent that held it at the copy, also in a fork handler of the program that runs in the child before the allocator's own. So the first allocation of an allocator never waits for a fork. It must not: the thread that makes it may hold a lock that the fork takes after the allocator's handler has run, in the handler of a library that was loaded earlier or in the C library itself, and a thread that creates a region keeps every other thread out of that allocator until it has published the region. A fork handler that the program registered before the allocator's, from a function that the loader called earlier, runs while the purge locks are held. It may allocate, from an allocator that nothing has used before too, and a `trim` that it calls gives nothing back.
- What the child cannot get back are the heaps of the parent's other threads and the blocks in their caches, which stay taken. If other threads held every spare heap at the fork, a thread of the child that has no heap of its own waits for a spare without end. The turn to commit, the lock on the list of regions and the mark of a thread that is creating a region name their holder by its process id, so a child whose process id is that of a holder it inherited waits for it without end. That can be the first process of a new process id namespace, whose id is 1, when the id of its parent is 1 too, or a later descendant that gets the id of an ancestor again. A fork does not copy memory locks, so the pages of a region backed with `Commit::Lock` are not pinned in the child. A region that a program maps itself has no handlers: its child keeps a purge lock that was held at the fork, gives no memory back from then on, and a claim of chunks that fails while that pass held chunks waits for them without end. A fork from a signal handler that interrupted a purge pass or the publishing of a region waits for a lock its own thread holds.
- A library that holds the allocator must not be unloaded while a thread that used it lives.
- A `Mailloc` that is not a `static` keeps its region and its thread-specific key for the life of the process when it is dropped.

[^scalloc]: [Fast, multicore-scalable, low-fragmentation memory allocation through large virtual memory and global data structures](https://dl.acm.org/doi/10.1145/2814270.2814294) reserves a 32 TB arena and finds metadata by arithmetic on addresses.
[^noreserve]: Linux honours the flag only "if allowed to overcommit" ([mm/mmap.c](https://github.com/torvalds/linux/blob/master/mm/mmap.c)), and a change of protection charges a range that becomes writable only if it was not mapped with the flag ([mm/mprotect.c](https://github.com/torvalds/linux/blob/master/mm/mprotect.c)).
[^go-arena]: The Go runtime's [malloc.go](https://github.com/golang/go/blob/master/src/runtime/malloc.go) describes heap arenas of 64 MB on 64-bit systems, and smaller ones on Windows "because all committed memory is charged to the process, even if it's not touched".
[^mimalloc-commit]: mimalloc's option `arena_eager_commit` is 2 by default, which its [README](https://github.com/microsoft/mimalloc) describes as eager commit of the arenas, usually 1 GiB, only on systems that overcommit.
[^tigerbeetle]: [A Database Without Dynamic Memory Allocation](https://tigerbeetle.com/blog/2022-10-12-a-database-without-dynamic-memory/) explains why TigerBeetle sizes everything from fixed limits at start-up and what that buys.
[^llfree]: [LLFree, scalable and optionally-persistent page-frame allocation](https://www.usenix.org/conference/atc23/presentation/wrenger) is a lock-free frame allocator whose every transaction is a single atomic change of a single cache line.
[^jwmalloc]: [jwmalloc, a verified memory allocator for mobile devices](https://www.usenix.org/conference/osdi26/presentation/wang-jiawei) uses a uniform slab size with pooling so that an emptied slab is reusable by any size class.
[^jemalloc]: The [jemalloc manual](https://jemalloc.net/jemalloc.3.html) describes its thread caches, which hold freed objects of each size class for reuse by the thread, and its slabs, whose free regions are tracked in a bitmap.
[^jemalloc-div]: jemalloc computes region indices with [a reciprocal multiplication instead of a division](https://github.com/jemalloc/jemalloc/blob/dev/src/div.c).
[^tcmalloc]: The [TCMalloc design](https://github.com/google/tcmalloc/blob/master/docs/design.md) describes its per-CPU caches, which are arrays of object pointers, the transfer cache between them, and how a cache's capacity grows when it alternates between running dry and overflowing.
[^snmalloc]: [snmalloc, a message passing allocator](https://www.microsoft.com/en-us/research/wp-content/uploads/2020/04/snmalloc.pdf) returns remote frees to the owning allocator as batched messages.
[^hoard]: [Hoard, a scalable memory allocator for multithreaded applications](https://people.cs.umass.edu/~emery/pubs/berger-asplos2000.pdf) shows how allocators cause false sharing between threads, and avoids it by returning freed blocks to the heap that owns their superblock.
[^temeraire]: [Beyond malloc efficiency to fleet efficiency](https://www.usenix.org/conference/osdi21/presentation/hunter) describes Temeraire, the hugepage-aware back end of TCMalloc, which fills huge pages densely so that whole ones come free.
[^mimalloc]: [mimalloc, free list sharding in action](https://www.microsoft.com/en-us/research/publication/mimalloc-free-list-sharding-in-action/) describes the per-thread heaps, the per-page free lists and the cross-thread free list.
[^mimalloc-thp]: The [mimalloc README](https://github.com/microsoft/mimalloc) documents that it uses transparent huge pages on Linux by default and then purges no less than 2 MiB at a time.
[^globalalloc]: The contract is in the documentation for [GlobalAlloc](https://doc.rust-lang.org/std/alloc/trait.GlobalAlloc.html), including the rules on unwinding and re-entrance.
