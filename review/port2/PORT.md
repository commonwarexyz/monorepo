# The owner's port on the merged stack (fd7d2b62b2)

GitHub rebased the refactoring stack onto main 00034c7de7, which leaves its tip at fd7d2b62b2 (`andre/iouring-hot-path-profiling`). This report covers the five port commits recreated on that tip. The sources are my previous port on 4b4a74e807 (notes in [PORT-FOLD.md](../deep/opus/PORT-FOLD.md)).

| Change | New commit (signed) | Source commit | Title |
| --- | --- | --- | --- |
| zrxwxxkp | 50b38f7061334748c287ba6a7a42fff6d2c8fe39 | 288debc20c | let lone spawns move to a searching worker |
| zsqsktmn | 451547c2fbeebbd35c5cbc90c1746fcff3e9b795 | ec238eb2fa | hand the oldest stolen runnable to the thief |
| kxuloyzo | da85d2c388c78b4ba9a5c1acf61a8ec6813a417b | f0a379eb65 | take a larger share of the global queue on busy workers |
| spvwowwk | c7e376bb21c89402d4c130f03792925d94f84f63 | 2771b84e5c | skip empty wakes after a steal that emptied its victim |
| rllmqtvq | 607578a3e2390ccb00e6ad58f30f8cf2ec18805c | 4c21e930d2 | wake an idle worker in the caller's cache domain |

The parent of zrxwxxkp is fd7d2b62b2. The author is André Silva <andrerfosilva@gmail.com>, and the committer is André Silva <123550+andresilva@users.noreply.github.com>. All five commits are SSH-signed. The change IDs are kept from the earlier port, with each tree set to the scratch commit's tree. No bookmark was created or moved, and nothing was pushed. The owner's messages are unchanged, since none of their statements became false.

## Method

1. I cherry-picked each source commit onto the previous result with `-X find-renames=30` in a scratch clone (/tmp/port3/repo, branch `port`, built from fd7d2b62b2), and resolved the conflicts by hand.
2. After each pick I compared it with its source commit. For every file, the changed lines (`git diff -U0`, + and - lines only) of the source commit against its parent were diffed with those of the new commit against its parent. `sched/sleep.rs` is mapped to `sched/timers.rs`. The full outputs are below. An empty result means the commit's changes match the source line for line.
3. I set each jj change's tree to the scratch tree and checked tree equality by git tree ID, then signed. The signed commits' trees equal the gated trees.

## What the stack changes listed for this port did

- **#5929 dropped (Deferred lanes are fields again).** No port code calls the removed Deferred methods or test accessors. Every commit compiles with `--tests` and with `--features loom`, so nothing needed adapting.
- **`ring_wait_entry` is now `RingWait::entry`.** The port does not use it.
- **`sched/sleep.rs` is now `sched/timers.rs`.** No port commit touches that file or adds a test in it. The test-name comparison maps `sched::sleep::` to `sched::timers::` anyway.
- **Refilled comment paragraphs.** These caused every conflict below. Each resolution keeps the stack's refilled text, adds the port's statements, and refills at 80 columns. The interdiffs show only line-wrapping differences in those paragraphs, plus the specific wording changes called out below.
- **Review fixes.**
  - Pool has no size assertion, and Global's offset_of assertion is untouched by the port, so neither conflicts.
  - Idle's assertion stays `size_of::<Idle>() <= 128`, with its comment adapted (rllmqtvq below).
  - `Runnable::deliver(self, origin: Origin)` merged with the port's `Pool::place`, which matches on `origin` to call `enqueue` or `enqueue_spawned`. Only the doc comment conflicted (zrxwxxkp below).
  - `Tree::abort`'s leaf return does not touch the port.

## Resolutions

All conflicts were in comments. No code conflicted, and every code hunk applied exactly as in the source commit (see the interdiffs).

### zrxwxxkp

| File | Conflict | Resolution |
| --- | --- | --- |
| runtime.rs, module doc, global queue paragraph | Refilled stack text vs the port's added sentence | Stack text plus the port's sentence "Several workers can recheck the same queue.", refilled. |
| runtime/tests.rs, doc of `catch_up_callback_after_the_count_returns` | Refilled stack text vs the port's new first paragraph (claim's count, spurious wake) | The port's paragraph, which describes its fixture, taken unchanged. It already carries R5's wording on the catch-up and a peer's rescue. The stack's second paragraph on the turn check sits outside the conflict and is unchanged. |
| sched/pool.rs, Stealing | Refilled stack paragraph vs the port's rewrite | Stack's first two sentences. "A lone runnable stays on its worker's queue" becomes the port's spawned-lone exception, followed by the port's unmarked-publication and `KICK` sentences, refilled. The port's two new paragraphs are kept unchanged. |
| sched/task.rs, doc of `Runnable::deliver` | The stack's new `deliver(self, origin: Origin)` doc vs the port's `deliver::<SPAWN>` doc | The stack's first sentence ("Deliver the runnable for `origin`, ...") replaces the port's sentence about the `SPAWN` const parameter, which no longer exists. The port's "An admitted woken runnable is handed to [`Pool::enqueue`], and an admitted first runnable to [`Pool::enqueue_spawned`], where another worker may steal it at once. Their documentation says where it ends up." replaces the stack's single-target sentence. The rest is the stack's text. |

### zsqsktmn

| File | Conflict | Resolution |
| --- | --- | --- |
| runtime.rs, module doc | Stack text (after zrxwxxkp) vs the port's "picks from its two queues" and held-runnable sentence | Both port statements on the stack text, refilled. |
| sched/pool.rs, Stealing | Same paragraph | The unmarked-publication sentence becomes the port's kept-runnable text (never published, polled next, offered to the global queue before callbacks or an unwind), refilled. |
| sched/pool.rs, `Shift` doc | Stack: "It names no worker state, so the caller supplies the run queue pop". Port: "plus the runnable a search stole for the next pick. It does not borrow the worker's `Local`, ..." | "... and the policy of that fallback, plus the runnable a search stole for the next pick. It names no other worker state, so the caller supplies the run queue pop". The port's addition is kept, and the stack's phrasing becomes "no other", since Shift now holds a stolen runnable. |
| sched/pool.rs, `Shift` methods | The stack's refilled `step` doc vs the port's new `hold`, `holds` and `offer` and its new `step` doc | The port's methods unchanged, and the port's `step` doc refilled. The stack's `//` comment below the doc ("The worker's drive loop is instantiated ...") is unchanged. |
| sched/pool.rs, `step` body comment | The stack's refilled comment vs the port's held-runnable early return and its comment "every pick from the two queues" | The port's code and comments taken whole. |

### kxuloyzo

| File | Conflict | Resolution |
| --- | --- | --- |
| runtime.rs, module doc | Stack text vs the port's `BUSY_SHARE` sentence | The sentence is inserted after the room and half-cap sentence, and the paragraph refilled. |
| sched/pool.rs, Placement | The stack's refilled Shift paragraph vs the port's busy-share sentence | The sentence is inserted before the half-full limit, and the paragraph refilled. |

### spvwowwk

Clean cherry-pick. The interdiff is empty: the commit's changed lines are identical to the source's.

### rllmqtvq

| File | Conflict | Resolution |
| --- | --- | --- |
| sched/idle.rs, `Idle` doc | The stack's refilled sentence vs the port's "and the workers' cache domains" | The port's wording. |
| sched/idle.rs, size assertion and comment | Stack: `size_of::<Idle>() <= 128`, with "the set, the count and the boxed slice handle fit in the 128-byte slot the pool pads them to". Port: `== if cfg!(test) { 88 } else { 64 }` | The stack's `<= 128` assertion is kept. The comment becomes "the set, the count, the boxed slice handle and the cache domains fit in the 128-byte slot the pool pads them to, 64 bytes in all, and 88 with the domains' test fields." The sizes are the ones the source commit asserted exactly; the test build passes the `<= 128` check, since the assertion is not cfg'd out for tests. |
| sched/idle.rs, `notify_global_fenced` | The stack's refilled doc vs the port's doc, signature with `near` and `let mut preferred` | The port's doc, signature and line taken whole. |

## Interdiffs (source commit vs new commit, changed lines per file)

`<` lines are the source commit's changes and `>` lines are the new commit's. Every difference is a refill of a stack paragraph or one of the resolutions above.

### zrxwxxkp
```
######## runtime/src/iouring/runtime.rs
9,11c9,10
< -//! counts when the search cap refuses it.
< +//! counts when the search cap refuses it. Several workers can recheck the
< +//! same queue.
---
> -//! when the search cap refuses it.
> +//! when the search cap refuses it. Several workers can recheck the same queue.
######## runtime/src/iouring/runtime/tests.rs
14,16c14,16
< -/// callback wakes two idle tasks into worker one's run queue and blocks
< -/// until worker two, parked, has run one of them, while the root holds worker
< -/// zero. A count held across the callback would keep worker two asleep.
---
> -/// callback wakes two idle tasks into worker one's run queue and blocks until
> -/// worker two, parked, has run one of them, while the root holds worker zero. A
> -/// count held across the callback would keep worker two asleep.
######## runtime/src/iouring/sched/pool.rs
1,11c1,11
< -//! destination has at least half its slots free. A lone runnable stays on
< -//! its worker's queue. [`super::queue`] describes the claim and copy, and
< -//! [`super::idle`] describes the search cap and how a backlog wakes a worker.
< +//! destination has at least half its slots free, taking a lone runnable only
< +//! if a spawn queued it (see below). It queues what it took in its own run
< +//! queue, unmarked, and runs again, so a runnable it took alone cannot be
< +//! stolen again before its poll. A push offers its run queue to a parked
< +//! worker only once [`KICK`] runnables are queued, so a lone runnable moves
< +//! only to a worker that is already looking for work. [`super::queue`]
< +//! describes the claim and copy, and [`super::idle`] describes the search cap
< +//! and how a backlog wakes a worker.
---
> -//! has at least half its slots free. A lone runnable stays on its worker's
> -//! queue. [`super::queue`] describes the claim and copy, and [`super::idle`]
> -//! describes the search cap and how a backlog wakes a worker.
> +//! has at least half its slots free, taking a lone runnable only if a spawn
> +//! queued it (see below). It queues what it took in its own run queue,
> +//! unmarked, and runs again, so a runnable it took alone cannot be stolen again
> +//! before its poll. A push offers its run queue to a parked worker only once
> +//! [`KICK`] runnables are queued, so a lone runnable moves only to a worker
> +//! that is already looking for work. [`super::queue`] describes the claim and
> +//! copy, and [`super::idle`] describes the search cap and how a backlog wakes a
> +//! worker.
######## runtime/src/iouring/sched/task.rs
1,13c1,12
< -    /// else is queued there or the pool has one worker, and an admitted
< -    /// runnable is handed to [`Pool::enqueue`], whose documentation says
< -    /// where it ends up. Otherwise, or when refused, it goes to the pool's
< -    /// global queue after the borrow, and the push wakes a parked worker. The
< -    /// caller must hold no `Local` borrow, since delivery can borrow the
< -    /// current worker.
< +    /// else is queued there or the pool has one worker. An admitted woken
< +    /// runnable is handed to [`Pool::enqueue`], and an admitted first runnable
< +    /// to [`Pool::enqueue_spawned`], where another worker may steal it at
< +    /// once. Their documentation says where it ends up. Otherwise, or when
< +    /// refused, it goes to the pool's global queue after the borrow, and the
< +    /// push wakes a parked worker. The caller must hold no `Local` borrow,
< +    /// since delivery can borrow the current worker.
---
> -    /// there or the pool has one worker, and an admitted runnable is handed to
> -    /// [`Pool::enqueue`], whose documentation says where it ends up. Otherwise,
> -    /// or when refused, it goes to the pool's global queue after the borrow,
> -    /// and the push wakes a parked worker. The caller must hold no `Local`
> -    /// borrow, since delivery can borrow the current worker.
> +    /// there or the pool has one worker. An admitted woken runnable is handed
> +    /// to [`Pool::enqueue`], and an admitted first runnable to
> +    /// [`Pool::enqueue_spawned`], where another worker may steal it at once.
> +    /// Their documentation says where it ends up. Otherwise, or when refused,
> +    /// it goes to the pool's global queue after the borrow, and the push wakes
> +    /// a parked worker. The caller must hold no `Local` borrow, since delivery
> +    /// can borrow the current worker.
```

### zsqsktmn
```
######## runtime/src/iouring/runtime.rs
3,8c3,7
< -//! Taking a share returns one runnable to poll next and queues the rest in
< -//! the run queue, no more than it has room for and no more than would fill it
< -//! to half. A pool worker that finds both queues empty after a service pass
< -//! tries to steal before parking, or relies on workers already holding search
< -//! counts when the search cap refuses it. Several workers can recheck the
< -//! same queue.
---
> -//! Taking a share returns one runnable to poll next and queues the rest in the
> -//! run queue, no more than it has room for and no more than would fill it to
> -//! half. A pool worker that finds both queues empty after a service pass tries
> -//! to steal before parking, or relies on workers already holding search counts
> -//! when the search cap refuses it. Several workers can recheck the same queue.
13,19c12,17
< +//! than would fill it to half. A pool worker that finds both queues empty
< +//! after a service pass tries to steal before parking, or relies on workers
< +//! already holding search counts when the search cap refuses it. Several
< +//! workers can recheck the same queue. A thief polls the oldest runnable it
< +//! stole next, ahead of both queues and outside the interval's count, and
< +//! offers it to the global queue first if it must run callbacks or unwind
< +//! before that poll.
---
> +//! than would fill it to half. A pool worker that finds both queues empty after
> +//! a service pass tries to steal before parking, or relies on workers already
> +//! holding search counts when the search cap refuses it. Several workers can
> +//! recheck the same queue. A thief polls the oldest runnable it stole next,
> +//! ahead of both queues and outside the interval's count, and offers it to the
> +//! global queue first if it must run callbacks or unwind before that poll.
######## runtime/src/iouring/sched/pool.rs
1,14c1,14
< -//! if a spawn queued it (see below). It queues what it took in its own run
< -//! queue, unmarked, and runs again, so a runnable it took alone cannot be
< -//! stolen again before its poll. A push offers its run queue to a parked
< -//! worker only once [`KICK`] runnables are queued, so a lone runnable moves
< -//! only to a worker that is already looking for work. [`super::queue`]
< -//! describes the claim and copy, and [`super::idle`] describes the search cap
< -//! and how a backlog wakes a worker.
< +//! if a spawn queued it (see below). It keeps the oldest runnable it took for
< +//! its next poll, queues the rest in its own run queue, and runs again. The
< +//! runnable it keeps is never published, so the thief polls it next without
< +//! queueing and popping it. A worker that must run callbacks or unwind before
< +//! that poll first offers it to the global queue, where the other workers can
< +//! take it, and the push wakes a parked worker if it claims one, so a callback
< +//! or destructor that waits for that task does not wait on its thief. A push
---
> -//! queued it (see below). It queues what it took in its own run queue,
> -//! unmarked, and runs again, so a runnable it took alone cannot be stolen again
> -//! before its poll. A push offers its run queue to a parked worker only once
> -//! [`KICK`] runnables are queued, so a lone runnable moves only to a worker
> -//! that is already looking for work. [`super::queue`] describes the claim and
> -//! copy, and [`super::idle`] describes the search cap and how a backlog wakes a
> -//! worker.
> +//! queued it (see below). It keeps the oldest runnable it took for its next
> +//! poll, queues the rest in its own run queue, and runs again. The runnable it
> +//! keeps is never published, so the thief polls it next without queueing and
> +//! popping it. A worker that must run callbacks or unwind before that poll
> +//! first offers it to the global queue, where the other workers can take it,
> +//! and the push wakes a parked worker if it claims one, so a callback or
> +//! destructor that waits for that task does not wait on its thief. A push
28,32c28,30
< -/// that fallback. It names no worker state, so the caller supplies the run
< -/// queue pop and keeps its own borrow scope around it.
< +/// that fallback, plus the runnable a search stole for the next pick. It does
< +/// not borrow the worker's `Local`, so the caller supplies the run queue pop
< +/// and keeps its own borrow scope around it.
---
> -/// fallback. It names no worker state, so the caller supplies the run queue pop
> +/// fallback, plus the runnable a search stole for the next pick. It names no
> +/// other worker state, so the caller supplies the run queue pop
40,42c38,40
< -    /// otherwise what `pop` returns from the worker's run queue, otherwise
< -    /// the global queue if its mirror is nonzero. A forced pick neither pops
< -    /// nor reads the mirror here, and a local hit reads no mirror.
---
> -    /// otherwise what `pop` returns from the worker's run queue, otherwise the
> -    /// global queue if its mirror is nonzero. A forced pick neither pops nor
> -    /// reads the mirror here, and a local hit reads no mirror.
68,74c66,72
< +    /// from the worker's run queue, otherwise the global queue if its mirror
< +    /// is nonzero. A held pick neither pops, reads the mirror, nor counts
< +    /// toward the interval. A forced pick neither pops nor reads the mirror
< +    /// here, and a local hit reads no mirror.
< -        // The interval counts every pick, so runnables queued here cannot
< -        // keep the global queue waiting however fast they requeue. A
< -        // countdown keeps a division off this path.
---
> +    /// from the worker's run queue, otherwise the global queue if its mirror is
> +    /// nonzero. A held pick neither pops, reads the mirror, nor counts toward
> +    /// the interval. A forced pick neither pops nor reads the mirror here, and
> +    /// a local hit reads no mirror.
> -        // The interval counts every pick, so runnables queued here cannot keep
> -        // the global queue waiting however fast they requeue. A countdown keeps
> -        // a division off this path.
```

### kxuloyzo
```
######## runtime/src/iouring/runtime.rs
1,7c1,6
< -//! than would fill it to half. A pool worker that finds both queues empty
< -//! after a service pass tries to steal before parking, or relies on workers
< -//! already holding search counts when the search cap refuses it. Several
< -//! workers can recheck the same queue. A thief polls the oldest runnable it
< -//! stole next, ahead of both queues and outside the interval's count, and
< -//! offers it to the global queue first if it must run callbacks or unwind
< -//! before that poll.
---
> -//! than would fill it to half. A pool worker that finds both queues empty after
> -//! a service pass tries to steal before parking, or relies on workers already
> -//! holding search counts when the search cap refuses it. Several workers can
> -//! recheck the same queue. A thief polls the oldest runnable it stole next,
> -//! ahead of both queues and outside the interval's count, and offers it to the
> -//! global queue first if it must run callbacks or unwind before that poll.
12,16c11,15
< +//! relies on workers already holding search counts when the search cap
< +//! refuses it. Several workers can recheck the same queue. A thief polls the
< +//! oldest runnable it stole next, ahead of both queues and outside the
< +//! interval's count, and offers it to the global queue first if it must run
< +//! callbacks or unwind before that poll.
---
> +//! relies on workers already holding search counts when the search cap refuses
> +//! it. Several workers can recheck the same queue. A thief polls the oldest
> +//! runnable it stole next, ahead of both queues and outside the interval's
> +//! count, and offers it to the global queue first if it must run callbacks or
> +//! unwind before that poll.
######## runtime/src/iouring/sched/pool.rs
1,9c1,8
< -//! take falls back to the local queue. A global take appends a batch only
< -//! when the run queue has room below half full. A worker whose run queue
< -//! stays at least half full can take at most one global runnable per
< -//! interval.
< +//! take falls back to the local queue. A busy worker can aim for a larger
< +//! share, since while it stays busy, what it leaves waits for its next check
< +//! unless another worker takes it. A global take appends a batch only when
< +//! the run queue has room below half full. A worker whose run queue stays at
< +//! least half full can take at most one global runnable per interval.
---
> -//! local queue. A global take appends a batch only when the run queue has room
> -//! below half full. A worker whose run queue stays at least half full can take
> -//! at most one global runnable per interval.
> +//! local queue. A busy worker can aim for a larger share, since while it stays
> +//! busy, what it leaves waits for its next check unless another worker takes
> +//! it. A global take appends a batch only when the run queue has room below
> +//! half full. A worker whose run queue stays at least half full can take at
> +//! most one global runnable per interval.
```

### spvwowwk
(empty)

### rllmqtvq
```
######## runtime/src/iouring/sched/idle.rs
9,10c9,10
< -/// slice of the unparkers of the workers it wakes. Each unparker is a handle
< -/// to the same word as the unparker in that worker's mailbox.
---
> -/// slice of the unparkers of the workers it wakes. Each unparker is a handle to
> -/// the same word as the unparker in that worker's mailbox.
17,23c17,21
< -// In native 64-bit x86_64 and aarch64 builds, the set, count and boxed
< -// slice handle occupy 32 bytes before the pool's cache padding.
< +// In native 64-bit x86_64 and aarch64 builds, the set, count, boxed slice
< +// handle and cache domains occupy 64 bytes before the pool's cache padding.
< +// Test builds add the domains' test fields.
< -const _: () = assert!(mem::size_of::<Idle>() == 32);
< +const _: () = assert!(mem::size_of::<Idle>() == if cfg!(test) { 88 } else { 64 });
---
> -// In native 64-bit x86_64 and aarch64 builds, the set, the count and the boxed
> -// slice handle fit in the 128-byte slot the pool pads them to.
> +// In native 64-bit x86_64 and aarch64 builds, the set, the count, the boxed
> +// slice handle and the cache domains fit in the 128-byte slot the pool pads
> +// them to, 64 bytes in all, and 88 with the domains' test fields.
46c44,46
< -    /// published the push and fenced.
---
> -    /// The wake of [`Self::notify_global`] after its fence, through `targets`,
> -    /// the workers' unparkers in worker order. The caller has published the
> -    /// push and fenced.
47a48,49
> +    /// The wake of [`Self::notify_global`] after its fence, through
> +    /// `targets`, the workers' unparkers in worker order. The caller has
```

## Gates

Each commit, and fd7d2b62b2 as the baseline, was gated in a fresh git-archive snapshot with a fresh target directory, with RUSTC_WRAPPER unset, taskset -c 0-19 and -j 16. The steps were:

- rustfmt nightly-2026-11-12 --check on the commit's changed .rs files, and git diff --check;
- cargo build (default, `--features external`, `--release --features loom`);
- clippy 1.100.0 --all-targets -D warnings, with and without loom;
- private rustdoc with RUSTDOCFLAGS='-D warnings --cfg commonware_stability_WIP';
- the native runtime lib suite, under `flock /tmp/gsnap2/tests.lock`.

At the tip I also ran clippy -D warnings and the tests of commonware-parallel, and `just check-stability -p commonware-runtime`. Every step passed and every test passed.

| Commit | Lib suite | Names added / removed vs parent | Source commit's |
| --- | --- | --- | --- |
| fd7d2b62b2 (base) | 1647 passed, 9 skipped | | |
| zrxwxxkp | 1658 passed | +13 −2 | +13 −2 |
| zsqsktmn | 1661 passed | +4 −1 | +4 −1 |
| kxuloyzo | 1663 passed | +2 | +2 |
| spvwowwk | 1665 passed | +2 | +2 |
| rllmqtvq | 1674 passed; commonware-parallel 395 passed; check-stability OK | +9 | +9 |

For the source names I ran `cargo nextest list` on each source commit, and the comparison maps `sched::sleep::` to `sched::timers::`. Each delta is identical name for name. At every commit the new name set is the source's plus the same 19 tests main added in `utils::buffer::paged::cache` (1647 = 1628 + 19 at the base). No source name is missing. Loom and Miri stay with CI.

Parity script output:
```
== base: OK fmt,diffcheck,build,build-ext,build-loom,clippy,clippy-loom,doc | tests-exit 0 | tests pass=1647 fail=0      Summary [  15.018s] 1647 tests run: 1647 passed, 9 skipped
   executed 1647 (skipped 9); source commit listed 1628 (renamed sleep->timers)
   names only at source: []
== zrxwxxkp: OK fmt,diffcheck,build,build-ext,build-loom,clippy,clippy-loom,doc | tests-exit 0 | tests pass=1658 fail=0      Summary [   6.650s] 1658 tests run: 1658 passed, 9 skipped
   executed 1658 (skipped 9); source commit listed 1639 (renamed sleep->timers)
   names only at source: []
   delta vs parent: new +13 -2; source +13 -2; SAME
== zsqsktmn: OK fmt,diffcheck,build,build-ext,build-loom,clippy,clippy-loom,doc | tests-exit 0 | tests pass=1661 fail=0      Summary [  14.547s] 1661 tests run: 1661 passed, 9 skipped
   executed 1661 (skipped 9); source commit listed 1642 (renamed sleep->timers)
   names only at source: []
   delta vs parent: new +4 -1; source +4 -1; SAME
== kxuloyzo: OK fmt,diffcheck,build,build-ext,build-loom,clippy,clippy-loom,doc | tests-exit 0 | tests pass=1663 fail=0      Summary [   6.326s] 1663 tests run: 1663 passed, 9 skipped
   executed 1663 (skipped 9); source commit listed 1644 (renamed sleep->timers)
   names only at source: []
   delta vs parent: new +2 -0; source +2 -0; SAME
== spvwowwk: OK fmt,diffcheck,build,build-ext,build-loom,clippy,clippy-loom,doc | tests-exit 0 | tests pass=1665 fail=0      Summary [   9.755s] 1665 tests run: 1665 passed, 9 skipped
   executed 1665 (skipped 9); source commit listed 1646 (renamed sleep->timers)
   names only at source: []
   delta vs parent: new +2 -0; source +2 -0; SAME
== rllmqtvq: OK fmt,diffcheck,build,build-ext,build-loom,clippy,clippy-loom,doc,parallel-clippy,stability | tests-exit 0 | tests pass=1674 fail=0      Summary [   6.909s] 1674 tests run: 1674 passed, 9 skipped | parallel-tests-exit 0      Summary [   2.840s] 395 tests run: 395 passed, 0 skipped
   executed 1674 (skipped 9); source commit listed 1655 (renamed sleep->timers)
   names only at source: []
   delta vs parent: new +9 -0; source +9 -0; SAME
```

The per-commit gate logs and name lists are in [gates/](gates/), one directory per change; `base` is fd7d2b62b2. The scratch clone with the unsigned port commits (7bf0eec3a8..92142b5d35, the same trees) is /tmp/port3/repo, branch `port`.
