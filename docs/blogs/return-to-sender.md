---
title: "Return to Sender"
description: "A worker hands a buffer to another thread, which drops it without reading a byte. Why should freeing it pull that data across cores? We built mailloc, a pure-Rust allocator built on one virtual reservation that ran 18% faster than mimalloc with 31% less peak memory across eight Rust application workloads."
date: "December 17th, 2026"
published-time: "2026-12-17T00:00:00Z"
modified-time: "2026-12-18T00:00:00Z"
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

Deleting the pool saved us from threading a pool through every Rust API that allocates I/O buffers, but it also exposed the limits of leaving everything to an off-the-shelf allocator. Many general-purpose allocators thread free lists through the freed blocks themselves, pulling cache lines across cores on remote frees. Others hold onto memory long after a burst ends, or scatter allocations across 2 MiB huge pages so whole pages rarely come back. On top of that, shipping an off-the-shelf C allocator in Rust meant maintaining a vendored C build.

So we built [`mailloc`](https://github.com/commonwarexyz/monorepo/tree/main/allocator/src/mailloc) (pronounced "mail-lock"), a pure-Rust allocator that takes its address space in one reservation. That lets us find which heap owns a small block from its address alone. Across eight Rust application workloads, `mailloc` ran **18% faster** than our default `mimalloc` configuration while using **31% less memory at peak**. The [results below](#did-it-work) cover the methodology and breakdown, with full hardware specs and all 87 workloads in [`BENCHMARKS.md`](https://github.com/commonwarexyz/monorepo/blob/main/allocator/mailloc/BENCHMARKS.md).

## Finding the owner of a block

When thread B drops our 96-byte buffer, Rust hands the allocator its address, size, and alignment, and that address is all we need to find its owner. `mailloc` asks the OS for one contiguous range of virtual addresses on first use and never maps growth segments afterward. We divide that range into 64 KiB chunks and keep one entry per chunk in a flat array called the chunk map.

A slab holds equal-sized blocks carved out of those chunks. For any block in a slab, subtracting the data start address and shifting right by 16 gives the chunk index, and one array load returns both the owning heap and the size class. On Linux we reserve 16 TiB of virtual address space by default (not 16 TiB of RAM). On a 64-bit machine that range is just a block of addresses on paper, so the uncommitted middle stays inaccessible and uses zero physical memory until the program actually grows into it. Single chunks grow upward from the low end while multi-chunk runs grow downward from the high end, keeping long-lived small slabs from fragmenting the space large buffers need.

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

Instead, `mailloc` keeps its free lists outside user blocks. Each heap holds a small stack of pointers for every size class. On a local cache hit, thread A just pops a pointer, and freeing the block pushes it back without touching the block or running an atomic read-modify-write.

When thread B frees a block owned by thread A, the size decides what happens next. On x86-64, a 128-byte block fills two whole cache lines, so thread B can keep it in its own cache without sharing a line with a neighbor thread A still uses. A 96-byte block can share a cache line with its neighbor. When thread B frees several of them, it leaves the blocks untouched and writes their pointers into an outbox message instead, packing up to 62 pointers into a single batch before pushing it to thread A's inbox with one atomic operation. Thread A detaches its inbox in one swap and copies those pointers into its cache without visiting the freed blocks.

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
    <noscript><p class="rts-noscript">An in-block free list writes push-at-head next-pointers into each freed 96-byte block and forces Thread A to walk those links sequentially on refill. In mailloc, Thread B leaves the blocks untouched, appends up to 62 pointers to its outbox, flushes them to Thread A in one atomic push, and Thread A detaches the inbox in one swap.</p></noscript>
    <svg class="rts-anim-svg" id="rts-fig2-svg" viewBox="0 0 760 326" role="img" aria-label="Animated side-by-side comparison showing an in-block free list writing push-at-head links into three 96-byte blocks and walking them right-to-left during refill, versus mailloc collecting three pointers into an outbox message, flushing them with one atomic push, and detaching the inbox in one swap while leaving the freed blocks untouched."></svg>
    <div class="rts-widget-note">
      <span id="rts-fig2-status"></span>
      <span>Click any step pill to inspect, or click the diagram to pause/resume.</span>
    </div>
  </div>
</figure>
```

::: {.image-caption}
Figure 2. Thread B writes pointers to three 96-byte blocks into one message (up to 62 fit per batch). Thread A detaches the inbox in one swap and refills its cache without visiting the freed blocks.
:::

## Returning memory to the OS

Even after a burst ends, a single live block can keep a whole page pinned in memory. On Linux, one 2 MiB transparent huge page covers the same space as 512 ordinary 4 KiB pages. That saves address translations, but handing back a single 64 KiB slice out of the middle can split the huge page back into 4 KiB pieces.

`mailloc` tracks each 64 KiB chunk with one bit in a flat bitmap. A single 64-bit word covers 4 MiB, which is exactly two 2 MiB huge pages. When a run of consecutive chunks fits inside either half, `mailloc` picks the fuller page and crosses the boundary only when it has to. Crowding live runs onto busy pages gives empty huge pages a much better chance of staying empty.

Once all of a slab's blocks have come back, its chunks can be reused for any other size class. As the program keeps allocating, `mailloc` periodically returns idle chunks to the OS without running a background thread. In the huge-page zone, it waits until an entire 2 MiB page is free before handing it back, and a service that goes quiet can trigger that cleanup directly.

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

We tuned `mailloc` on 52 synthetic workloads, then measured it on two Linux suites (eight Rust application workloads and 27 C and C++ benchmark cases), taking ten samples per allocator in rotating order. We compared per-workload medians against our vendored `mimalloc` 3.5.3 and took the geometric mean of those ratios.

::: {.image-container}
```{=html}
<img src="/imgs/return-to-sender-apps.svg" alt="Paired horizontal bar chart comparing mailloc with mimalloc across all eight Rust application workloads in warm throughput change and peak resident set size (RSS) change.">
```

::: {.image-caption}
Figure 4. Warm throughput and peak resident set size (RSS) relative to `mimalloc` on eight Rust application workloads. Across the suite, `mailloc` ran 18% faster with 31% less peak memory.
:::
:::

The biggest jump came in a Rayon pipeline that builds, sorts, and groups 1.2 million records across worker threads before the caller thread drops the groups. With `mailloc`, throughput reached 2.55 million records per second, up from 1.22 million with `mimalloc` (2.08×), while using 9% less memory at peak. Across the other seven Rust workloads, `mailloc` averaged 9% higher throughput than `mimalloc`. Across all five tested allocators, it posted the highest median throughput on six of the eight workloads and the lowest peak memory of the four custom allocators, with only the system allocator using less.

Cross-thread traffic does not guarantee a win. In a synthetic one-way channel benchmark (`channel 4 pairs`), four producer threads allocate blocks ranging from 32 to 512 bytes and send them to four consumer threads that only drop them. Here `jemalloc` handled 23% more blocks per second than `mailloc` (and edged out `mailloc` by 13% on `channel 1 pair` with overlapping intervals, though `mailloc` nearly doubled `mimalloc` on `channel 4 pairs` and more than doubled it on `channel 1 pair`). In the Tokio channel workload, where four workers transform and route messages, `mailloc` ran 31% faster than `mimalloc` with 39% less peak memory, while `jemalloc` led `mailloc` by 4% in throughput.

We also tested `mailloc`, `mimalloc`, `snmalloc`, and `jemalloc` across 27 C and C++ benchmark cases from `mimalloc-bench`. `mailloc` ran about 4% faster than `mimalloc` (ahead of `snmalloc` at 0.95× and `jemalloc` at 0.80×) and used 29% less memory at peak, the lowest geometric mean footprint of the four. `mailloc` posted the fastest median on 16 of the 27 cases (including `xmalloc-testN`, `mstressN`, `sh6benchN`, and `leanN`), while `snmalloc` led on `glibc-thread` (10%), `redis` (6%), `glibc-simple` (2%), and `cfrac` (2%).

::: {.image-container}
```{=html}
<img src="/imgs/return-to-sender-memory.svg" alt="Three-panel bar chart on a common 0 to 280 MiB scale showing retained memory across burst retention, random half freed, and phase churn for mailloc, mimalloc, jemalloc, snmalloc, and system.">
```

::: {.image-caption}
Figure 5. Resident memory above the pre-test baseline on a common 0–280 MiB scale across the three development memory workloads. The whisker on `mailloc` shows the 95% bootstrap interval for the median.
:::
:::

We also measured how much memory a process kept after freeing 256 MiB of 1 KiB blocks. We waited 400 ms, ran 10,000 small allocations and frees, and waited another 400 ms. The system allocator dropped to 0.2 MiB above baseline, `mailloc` held 10.7 MiB, and `mimalloc`, `jemalloc`, and `snmalloc` each stayed above 260 MiB. `mailloc` begins returning idle chunks after 10 ms (100 ms for huge pages), whereas our default `mimalloc` configuration waits four seconds before purging, so this test sampled well before `mimalloc`'s deadline.

In a separate test that allocates two million 64-byte blocks and frees half at random, all four custom allocators stayed within 4 MiB of each other. When the working set shifted across size classes (`phase churn`), `mailloc` held the most memory, averaging 185.0 MiB above baseline compared with 138.1 MiB for the system allocator. Full tables across all 87 workloads and machine details live in [`BENCHMARKS.md`](https://github.com/commonwarexyz/monorepo/blob/main/allocator/mailloc/BENCHMARKS.md).

## What happens when the reservation fills?

Our existing `mimalloc` wrapper already lets a Rust binary reserve memory up front, choose a purge delay, and export allocator metrics. With our defaults, though, when an arena fills or fragments, or when a large or over-aligned buffer arrives, `mimalloc` can add another arena or map fresh memory directly from the OS and unmap it on release. Because `mailloc` takes one reservation at startup and never adds growth mappings, it eliminates that `mmap` and `munmap` churn. In lazy mode on Linux, memory becomes writable in coarse steps as the heap grows, and emptied slabs recycle across size classes without asking the kernel for new segments.

For long-lived services like consensus nodes and storage engines, we also want the option to decide in advance how much memory the allocator is allowed to hand out. With `mailloc`, we can cap the heap at 8 GiB and ask the OS to lock the entire region in RAM at startup. Once initialized, allocations inside that locked region need no `mmap` or `mprotect` calls and take no demand page faults.

```rust
use commonware_allocator::mailloc::{Capacity, Commit, Config, Mailloc};

// Hard 8 GiB chunk cap, locked in RAM at startup.
// Locking also requires RLIMIT_MEMLOCK room for allocator metadata.
#[global_allocator]
static GLOBAL: Mailloc = Mailloc::with_config(
    Config::new()
        .capacity(Capacity::Fixed(8 << 30))
        .max_heaps(256)
        .commit(Commit::Lock),
);
```

Turning on a hard memory cap in an existing Rust service is not a one-line drop-in change. Ordinary collections like `Vec` and `HashMap` abort the process on allocation failure, and operators have to size `max_heaps` alongside the chunk ceiling because metadata and per-heap bin slots sit outside the 8 GiB budget and count toward `RLIMIT_MEMLOCK` when locked. Even so, that is where we want to go. Inspired by [TigerStyle](https://github.com/tigerbeetle/tigerbeetle/blob/main/docs/TIGER_STYLE.md), we aspire to declare resource limits up front across long-lived Commonware services instead of letting unbounded growth drift into the OOM killer. Getting there means pairing `mailloc`'s fixed reservation with bounded queues, fallible allocation paths (`try_reserve`), and explicit backpressure across the stack. Until a service is ready for a hard cap, `mailloc` still works lazily out of the box, letting workers call `flush_thread` before going idle and letting a maintenance task return unused pages through `maintain` or `trim`.

Most of the time, the best memory allocator is one you never have to think about. Owning ours in pure Rust means we can keep pushing our services toward bounded, predictable memory without maintaining a vendored C build or leaving performance on the table. `mimalloc` remains the default in [`commonware-allocator`](https://github.com/commonwarexyz/monorepo/tree/main/allocator) while `mailloc` matures at [`ALPHA` stability](https://github.com/commonwarexyz/monorepo#stability) on 64-bit Linux and macOS. If you want to dig deeper into the design, concurrency tests, or full benchmark results, read [`DESIGN.md`](https://github.com/commonwarexyz/monorepo/blob/main/allocator/mailloc/DESIGN.md) and [`BENCHMARKS.md`](https://github.com/commonwarexyz/monorepo/blob/main/allocator/mailloc/BENCHMARKS.md), or [give it a try](https://github.com/commonwarexyz/monorepo/tree/main/allocator/mailloc#mailloc).

```{=html}
<script type="module" src="return-to-sender.js"></script>
```
