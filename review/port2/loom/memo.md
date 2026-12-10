# Loom review of the last-search return and marked owner pop

**X1 and X6 need a change to the global branch of park.** When one global runnable remains, that branch can strand it across two blocking I/O callbacks. The ordinary last-return checks passed the backlog and take races on both branches. X4's owner-pop and thief-claim protocol passed its transfer and wrap models.

## One runnable can remain queued with a worker available

Use three pool workers, two outstanding I/O requests and one foreign push. No weak read is required.

1. Worker 0 and spare worker 1 observe their respective parker sequences and publish idle on empty queues. Worker 2 fails an empty search and keeps the sole search count until it publishes.
2. A foreign producer pushes global runnable G. The global notification claims the lowest published bit, worker 0, reserves its count, and advances its sequence. Worker 1 remains parked.
3. Worker 0's ring arm sees the sequence change, so its wait is rejected. Worker 0 withdraws its claim and a nonempty catch-up batch returns its inherited count. Worker 2 still holds one, so this return cannot hand work on. The callback waits for G to run.
4. Worker 2 publishes idle, returns the last count, sees G in its global check and withdraws its own unclaimed bit. The post-fence predicate sees one global runnable and no stealable local queue. Discounting one gives false. Worker 2 returns Park::Run without taking G.
5. Worker 2 owes deferred kernel service. Its catch-up makes a callback ready and invokes it before the next runnable pick. It also waits for G. Worker 1 received no notification, nobody holds a search count, and G is still global. With no other events or deadlines the state can persist indefinitely.

The ring rejection and both pre-callback count returns are legal production paths. On X1 see `runtime/src/iouring/engine/driver.rs:635`, `runtime/src/iouring/runtime.rs:1371`, `:1662`, `:1918` and `:1951`, and `runtime/src/iouring/sched/idle.rs:694`. On X6 see the same driver and `runtime/src/iouring/runtime.rs:1337`, `:1625`, `:1872` and `:1892`, and `runtime/src/iouring/sched/idle.rs:661`. The drive loop explicitly releases the count because callbacks can wait for a peer. In X1 the runnable hand-over only holds something after a successful steal. Both workers in this schedule reach callbacks without a held runnable.

The singleton regression checks a real sequence change, bit withdrawal and pending global runnable at the callback boundary. It models the outstanding I/O and the blocking user callback by their control-flow effects. It does not run a kernel or arbitrary user code. The second park model adds an independent owner with two unmarked local wakes, races both pushes with the count return, and checks that the spare receives a wake when the global branch is taken. A claim may precede its actual notification, so the model admits the ring arm succeeding in that interval and applies the callback oracle only to a rejected arm. Clearing the idle bit on its own is insufficient evidence of wake delivery.

## What the ordinary gate and the marked pop require

**The ordinary last return.** For a persistent local backlog racing the final return, either the push sees the count relinquished and kicks, or the return's post-fence read sees the backlog. An idle peer that missed the backlog while a count was held depends on that handoff. When a global take publishes work to a local queue without kicking, reading the released global length before scanning local queues also matters. A local-first scan can read an empty local, race the transfer, then read an empty global. The controls reproduced both failures with the returning thread terminated and both the owner and its peer blocked.

**X4.** A marked singleton is won through the same head-word compare-exchange by its owner and by its thief. When the owner wins, a thief using the previous head cannot acquire the item. When the thief wins, the owner sees either an active claim or an advanced real head. The release of a claim changes the held extent, never recreating the old real head. A second push uses the next slot, including when the position wraps. Only the owner can legally issue that push. Each model checks both winner schedules across enumerated runs, and checks exact token values and final emptiness in every schedule. Crossing a boundary tests modular arithmetic, but does not cover an entire counter cycle while one operation is stalled.

