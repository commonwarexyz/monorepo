---
title: "Return to Sender"
description: "A worker hands a buffer to another thread, which drops it without reading a byte. Why should freeing it pull that data across cores? We built bcmalloc, a pure-Rust allocator built on one virtual reservation that ran 17% faster than mimalloc with 32% less peak memory across eight held-out Rust workloads."
date: "December 17th, 2026"
published-time: "2026-12-17T00:00:00Z"
modified-time: "2026-12-17T00:00:00Z"
author: "Ben Clabby"
author_twitter: "https://x.com/vex_0x"
url: "https://commonware.xyz/blogs/return-to-sender"
image: "https://commonware.xyz/imgs/return-to-sender.png"
katex: false
---

```{=html}
<link rel="stylesheet" href="return-to-sender.css">
```

A worker reads a message into a buffer and hands it to another thread. By the time the second thread gets to it, the request has timed out. It drops the buffer without reading a byte. Why should freeing it pull any of that data into the second core's cache?

We spent a lot of time profiling how Commonware moves buffers through the network and storage stack. When we compared our buffer pool with allocating directly through `mimalloc`, most of our journal and paged-cache benchmarks landed [within 2%](https://github.com/commonwarexyz/monorepo/issues/4975). We [deleted the pool](https://github.com/commonwarexyz/monorepo/pull/5277), which left the global allocator in charge of deciding where every freed buffer goes next.

Deleting the pool saved us from threading a pool through every Rust API that allocates I/O buffers, but it also exposed the limits of leaving everything to an off-the-shelf allocator. Many general-purpose allocators thread free lists through the freed blocks themselves, pulling cache lines across cores on remote frees. Others hold onto memory long after a burst ends, or scatter allocations across 2 MiB huge pages so whole pages rarely come back. Because they map new arenas as a process grows, they also cannot enforce a hard upfront memory ceiling without falling back to fresh OS mappings, and shipping one in Rust meant maintaining a vendored C build.

So we built [`bcmalloc`](https://github.com/commonwarexyz/monorepo/tree/main/allocator/src/bcmalloc), a pure-Rust allocator that takes its address space in one reservation. That lets us find which heap owns a small block from its address alone. Across eight held-out Rust workloads, `bcmalloc` ran **17% faster** than our default `mimalloc` configuration while using **32% less memory at peak**.

## Finding the owner of a block

When thread B drops our 96-byte buffer, Rust hands the allocator its address, size, and alignment, and that address is all we need to find its owner. `bcmalloc` asks the OS for one contiguous range of virtual addresses on first use and never maps growth segments afterward. We divide that range into 64 KiB chunks and keep one entry per chunk in a flat array called the chunk map.

A slab holds equal-sized blocks carved out of those chunks. For any block in a slab, subtracting the data start address and shifting right by 16 gives the chunk index, and one array load returns both the owning heap and the size class. On Linux we reserve 16 TiB of virtual address space by default (not 16 TiB of RAM). On a 64-bit machine that range is just a block of addresses on paper, so the uncommitted middle stays inaccessible and uses zero physical memory until the program actually grows into it. Single chunks grow upward from the low end while multi-chunk runs grow downward from the high end, keeping large buffers from fragmenting small slabs.

```{=html}
<figure class="rts-widget" id="rts-fig1">
  <div class="rts-widget-head">
    <span class="rts-widget-title">One reservation on Linux (schematic)</span>
    <div class="rts-widget-controls">
      <button type="button" class="rts-btn active" data-rts-f1-step="0">1. grow inward</button>
      <button type="button" class="rts-btn" data-rts-f1-step="1">2. drop buffer</button>
      <button type="button" class="rts-btn" data-rts-f1-step="2">3. flat index</button>
      <button type="button" class="rts-btn" data-rts-f1-step="3">4. owner &amp; class</button>
      <button type="button" class="rts-btn" id="rts-fig1-pause">Pause</button>
    </div>
  </div>
  <div class="rts-widget-body">
    <noscript><p class="rts-noscript">One contiguous Linux reservation commits small slabs from the low end and large runs from the high end while the middle stays inaccessible. For a 96-byte buffer in chunk #2, subtracting the data base address and shifting right by 16 indexes straight into entry 2 of the flat chunk map, returning Heap A and class 96 B.</p></noscript>
    <svg class="rts-anim-svg" id="rts-fig1-svg" viewBox="0 0 760 250" role="img" aria-label="Animated schematic of one part of a lazy Linux reservation growing inward from both ends while the middle stays inaccessible, followed by a 96-byte buffer address indexing directly into the flat chunk map to read Heap A and class 96 B."></svg>
    <div class="rts-widget-note">
      <span id="rts-fig1-status"></span>
      <span>Click any step pill to inspect, or click the diagram to pause/resume.</span>
    </div>
  </div>
</figure>
```

::: {.image-caption}
Figure 1. One part of the reservation on Linux. The 96-byte buffer lies in chunk #2. Entry 2 of the chunk map tells thread B which heap owns it and its size class.
:::

## Reusing a block across threads

Now thread B knows thread A owns our 96-byte buffer. One way to track free blocks is to write the address of the next free block inside each block itself. When thread B frees thread A's buffer that way, the write can pull that cache line across cores to B. Later, when thread A needs those blocks again, it has to follow those links one by one.

Instead, `bcmalloc` keeps its free lists outside user blocks. Each heap holds a small stack of pointers for every size class. On a local cache hit, thread A just pops a pointer, and freeing the block pushes it back without touching the block or running an atomic instruction.

When thread B frees a block owned by thread A, the size decides what happens next. On x86-64, a 128-byte block fills two whole cache lines, so thread B can keep it in its own cache without sharing a line with a neighbor thread A still uses. A 96-byte block can share a cache line with its neighbor, so thread B leaves the block untouched and writes its pointer into an outbox message instead. Thread B can pack up to 62 pointers into one message before sending the batch to thread A's inbox with a single atomic push. Thread A detaches its inbox in one swap and copies those pointers into its cache without visiting the freed blocks.

```{=html}
<figure class="rts-widget" id="rts-fig2">
  <div class="rts-widget-head">
    <span class="rts-widget-title">Cross-thread free of three 96-byte blocks</span>
    <div class="rts-widget-controls">
      <button type="button" class="rts-btn active" data-rts-f2-step="0">1. free 3 blocks</button>
      <button type="button" class="rts-btn" data-rts-f2-step="1">2. flush outbox</button>
      <button type="button" class="rts-btn" data-rts-f2-step="2">3. refill cache</button>
      <button type="button" class="rts-btn" id="rts-fig2-pause">Pause</button>
    </div>
  </div>
  <div class="rts-widget-body">
    <noscript><p class="rts-noscript">An in-block free list writes push-at-head next-pointers into each freed 96-byte block and forces Thread A to walk those links sequentially on refill. In bcmalloc, Thread B leaves the blocks untouched, appends up to 62 pointers to its outbox, flushes them to Thread A in one atomic push, and Thread A detaches the inbox in one swap.</p></noscript>
    <svg class="rts-anim-svg" id="rts-fig2-svg" viewBox="0 0 760 326" role="img" aria-label="Animated side-by-side comparison showing an in-block free list writing push-at-head links into three 96-byte blocks and walking them right-to-left during refill, versus bcmalloc collecting three pointers into an outbox message, flushing them with one atomic push, and detaching the inbox in one swap while leaving the freed blocks untouched."></svg>
    <div class="rts-widget-note">
      <span id="rts-fig2-status"></span>
      <span>Click any step pill to inspect, or click the diagram to pause/resume.</span>
    </div>
  </div>
</figure>
```

::: {.image-caption}
Figure 2. Thread B writes three 96-byte addresses into one message (up to 62 fit per batch). Thread A detaches the inbox in one swap and refills its cache without visiting the freed blocks.
:::

## Returning memory to the OS

Even after a burst ends, a single live block can keep a whole page pinned in memory. On Linux, one 2 MiB transparent huge page covers the same space as 512 ordinary 4 KiB pages. That saves address translations, but handing back a single 64 KiB slice out of the middle forces the kernel to split the huge page back into 4 KiB pieces.

`bcmalloc` tracks each 64 KiB chunk with one bit in a flat bitmap. A single 64-bit word covers 4 MiB, which is exactly two 2 MiB huge pages. When a run of consecutive chunks fits inside either half, `bcmalloc` picks the fuller page and crosses the boundary only when it has to. Crowding live runs onto busy pages gives empty huge pages a much better chance of staying empty.

Once all of a slab's blocks have come back, its chunks can be reused for any other size class. As the program keeps allocating, `bcmalloc` periodically returns idle chunks to the OS without running a background thread. In the huge-page zone, it waits until an entire 2 MiB page is free before handing it back, and a service that goes quiet can trigger that cleanup directly.

```{=html}
<figure class="rts-widget" id="rts-fig3">
  <div class="rts-widget-head">
    <span class="rts-widget-title">Packing chunks inside one 64-bit word (two 2 MiB huge pages)</span>
    <div class="rts-widget-controls">
      <span>Run</span>
      <button type="button" class="rts-btn" data-rts-bf-k="1">1</button>
      <button type="button" class="rts-btn" data-rts-bf-k="2">2</button>
      <button type="button" class="rts-btn active" data-rts-bf-k="3">3</button>
      <button type="button" class="rts-btn" data-rts-bf-k="4">4</button>
      <button type="button" class="rts-btn" data-rts-bf-k="8">8</button>
      <button type="button" class="rts-btn primary" id="rts-bf-claim">Allocate</button>
      <button type="button" class="rts-btn" id="rts-bf-reset">Reset</button>
      <button type="button" class="rts-btn" id="rts-bf-pause">Pause</button>
    </div>
  </div>
  <div class="rts-widget-body">
    <noscript><p class="rts-noscript">One 64-bit bitmap word covers two 2 MiB huge pages (chunks 0&ndash;31 and 32&ndash;63). With 19 chunks used in Huge Page 0 and 0 in Huge Page 1, the first four 3-chunk allocations pack into Huge Page 0 (starting at chunks 29, 23, 13, and 6), leaving Huge Page 1 completely empty until the fifth allocation needs space.</p></noscript>
    <div class="rts-bf-halves">
      <div class="rts-bf-half" id="rts-bf-half-a">
        <div class="rts-bf-half-head">
          <strong>Huge Page 0 (chunks 0&ndash;31)</strong>
          <span id="rts-bf-stat-a"></span>
        </div>
        <div class="rts-bf-grid" id="rts-bf-grid-a"></div>
      </div>
      <div class="rts-bf-half" id="rts-bf-half-b">
        <div class="rts-bf-half-head">
          <strong>Huge Page 1 (chunks 32&ndash;63)</strong>
          <span id="rts-bf-stat-b"></span>
        </div>
        <div class="rts-bf-grid" id="rts-bf-grid-b"></div>
      </div>
    </div>
    <div class="rts-widget-note">
      <span id="rts-bf-decision"></span>
      <span>Dark = used &middot; Blue = just allocated &middot; Green = next pick. Click Pause or any chunk to experiment.</span>
    </div>
  </div>
</figure>
```

::: {.image-caption}
Figure 3. Watch four allocations of three chunks pack into Huge Page 0 before the fifth finally uses Huge Page 1. Click Pause or any chunk to experiment.
:::

## Did it work?

We tuned `bcmalloc` on 52 synthetic workloads. We then tested it on two held-out Linux suites, running each workload ten times per allocator in rotating order. We compared per-workload medians against our vendored `mimalloc` 3.5.3 and took the geometric mean of those ratios.

```{=html}
<img src="/imgs/return-to-sender-apps.svg" style="display: block; width: 100%; height: auto; margin: 24px auto 6px;" alt="Paired horizontal bar chart comparing bcmalloc with mimalloc across all eight held-out Rust workloads in warm throughput change and peak RSS change.">
```

::: {.image-caption}
Figure 4. Warm throughput and peak resident memory relative to `mimalloc` on eight held-out Rust workloads. Across the suite, `bcmalloc` ran 17% faster with 32% less peak memory.
:::

The biggest jump came in a Rayon pipeline that builds, sorts, and groups 1.2 million records across worker threads before the caller thread drops the groups. With `bcmalloc`, throughput reached 2.80 million records per second, up from 1.33 million with `mimalloc` (2.11×), while using 10% less memory at peak. Across the other seven Rust workloads, `bcmalloc` averaged 7% higher throughput than `mimalloc`, posting the highest median of the five tested allocators on six of the eight workloads.

Cross-thread traffic does not guarantee a win. In a synthetic one-way channel benchmark (`channel 1 pair`), one thread allocates 32 to 512 byte blocks and sends them to a second thread that only drops them. Here `mimalloc` handled 83% more blocks per second than `bcmalloc`, and `jemalloc` handled 96% more. We chose not to tune for this case. `bcmalloc` intentionally batches most remote frees back to the owning heap instead of reusing larger blocks on the freeing thread, because local reuse pulls dirty cache lines across L3 caches on multi-CCD machines. Adding a special path for a tight one-producer, one-consumer loop would complicate the hot path for a microbenchmark that did not carry over to the held-out suites, where `tokio channels` ran 28% faster with 38% less peak memory.

We also tested `bcmalloc`, `mimalloc`, `snmalloc`, and `jemalloc` across 27 C and C++ programs from `mimalloc-bench`. `bcmalloc` ran about 2% faster than `mimalloc` (ahead of `snmalloc` at 0.94× and `jemalloc` at 0.82×) and used 31% less memory at peak, the lowest geometric mean footprint of the four. `jemalloc` still led on `xmalloc-testN` by 8.7%, and `mimalloc` posted lower median runtimes on `mstressN` and `sh6benchN` with overlapping observed ranges.

```{=html}
<img src="/imgs/return-to-sender-memory.svg" style="display: block; width: 100%; height: auto; margin: 24px auto 6px;" alt="Three-panel bar chart on a common 0 to 280 MiB scale showing retained memory across burst retention, random half freed, and phase churn for bcmalloc, mimalloc, jemalloc, snmalloc, and system.">
```

::: {.image-caption}
Figure 5. Resident memory above the pre-test baseline on a common 0–280 MiB scale across the three development memory workloads. The whisker on `bcmalloc` shows the 95% bootstrap interval for the median.
:::

We also measured how much memory a process kept after freeing 256 MiB of 1 KiB blocks. We waited 400 ms, ran 10,000 small allocations and frees, and waited another 400 ms. The system allocator dropped to 0.2 MiB above baseline, `bcmalloc` held 10.7 MiB, and `mimalloc`, `jemalloc`, and `snmalloc` each stayed above 260 MiB. Our default `mimalloc` configuration waits four seconds before purging, so this test sampled well before its deadline.

When we freed a random half of the blocks instead, all four custom allocators stayed within 4 MiB of each other. When the working set shifted across size classes (`phase churn`), `bcmalloc` held the most memory, averaging 184.2 MiB above baseline compared with 135.2 MiB for the system allocator. Full tables across all 87 workloads and machine details live in [`BENCHMARKS.md`](https://github.com/commonwarexyz/monorepo/blob/main/allocator/bcmalloc/BENCHMARKS.md).

## What happens when the reservation fills?

Our existing `mimalloc` wrapper already lets a Rust binary reserve memory up front, choose a purge delay, and export allocator metrics. When an arena fills or fragments, though, or when a large or over-aligned buffer arrives, `mimalloc` falls back to mapping fresh memory from the OS and unmapping it on release. Because `bcmalloc` takes one reservation at startup and never adds growth mappings, it eliminates that `mmap` and `munmap` churn. In lazy mode on Linux, memory becomes writable in coarse steps as the heap grows, and emptied slabs recycle across size classes without asking the kernel for new segments.

For long-lived services like consensus nodes and storage engines, we also want the option to decide in advance how much memory the allocator is allowed to hand out. With `bcmalloc`, we can cap the heap at 8 GiB and ask the OS to lock the entire region in RAM at startup. Once initialized, allocations inside that locked region need no `mmap` or `mprotect` calls and take no demand page faults.

```rust
use commonware_allocator::bcmalloc::{Bcmalloc, Capacity, Commit, Config};

// Hard 8 GiB chunk cap, locked in RAM at startup.
// Locking also requires RLIMIT_MEMLOCK room for allocator metadata.
#[global_allocator]
static GLOBAL: Bcmalloc = Bcmalloc::with_config(
    Config::new()
        .capacity(Capacity::Fixed(8 << 30))
        .max_heaps(256)
        .commit(Commit::Lock),
);
```

Turning on a hard memory cap in an existing Rust service is not a one-line drop-in change. Ordinary collections like `Vec` and `HashMap` abort the process on allocation failure, and operators have to size `max_heaps` alongside the chunk ceiling because metadata and per-heap bin slots sit outside the 8 GiB budget and count toward `RLIMIT_MEMLOCK` when locked. Even so, that is where we want to go. Inspired by [TigerStyle](https://github.com/tigerbeetle/tigerbeetle/blob/main/docs/TIGER_STYLE.md), we aspire to declare resource limits up front across long-lived Commonware services instead of letting unbounded growth drift into the OOM killer. Getting there means pairing `bcmalloc`'s fixed reservation with bounded queues, fallible allocation paths (`try_reserve`), and explicit backpressure across the stack. Until a service is ready for a hard cap, `bcmalloc` still works lazily out of the box, letting workers call `flush_thread` before going idle and letting a maintenance task return unused pages through `maintain` or `trim`.

Most of the time, the best memory allocator is one you never have to think about. Owning ours in pure Rust means we can keep pushing our services toward bounded, predictable memory without maintaining a vendored C build or leaving performance on the table. `mimalloc` remains the default in [`commonware-allocator`](https://github.com/commonwarexyz/monorepo/tree/main/allocator) while `bcmalloc` matures at `WIP` stability on 64-bit Linux and macOS. If you want to dig deeper into the design, concurrency tests, or full benchmark results, read [`DESIGN.md`](https://github.com/commonwarexyz/monorepo/blob/main/allocator/bcmalloc/DESIGN.md) and [`BENCHMARKS.md`](https://github.com/commonwarexyz/monorepo/blob/main/allocator/bcmalloc/BENCHMARKS.md) and give it a try.

```{=html}
<script type="module" src="return-to-sender.js"></script>
```
