# io_uring microbenchmarks

This scratch crate runs the io_uring rows of eight Commonware benchmarks from
`70a2bf018d59b7e9e923c09586b40564635fab12` against the same public API on
A (`7d01f03b8f3859e2a17ac214a5a1aa7f460c2b85`) and B
(`3f287b97a39f13f99e1389ad46f2a239439f6b38`).

Copy this directory into each source archive as `perf-micro/` beside `runtime/`
and add `"perf-micro"` to that archive's workspace members. From the archive
root, the workspace's Cargo configuration enables the runtime's Linux ALPHA
API. Build each revision into a separate target directory.

```sh
cargo build --release -p perf-micro
target/release/perf-micro --list
target/release/perf-micro self_wake_64
```

Each successful case writes one JSON line. `value` is measured nanoseconds
divided by `ops`, with lower values indicating faster work. `operation` gives
the denominator and `iterations` counts complete repetitions of the original
workload. `elapsed_ns` is the total across the workload's timed intervals.

## Cases

| Case | Original workload per iteration | Iterations per process | One operation |
| --- | --- | ---: | --- |
| `spawn_join_1`, `spawn_join_64`, `spawn_join_1024` | One batch of 1, 64, or 1024 ready tasks, joined as a group | 524,288 / 8,192 / 512 | One ready task spawned and joined |
| `self_wake_1`, `self_wake_64`, `self_wake_1024` | 65,536 self-wakes split evenly across 1, 64, or 1024 tasks | 64 each | One self-wake |
| `foreign_wake_1`, `foreign_wake_64` | 65,536 wakes split evenly across 1 or 64 tasks, with a foreign helper and a channel sized to the task count | 2 / 12 | One foreign handoff |
| `parked_wake` | One root waker sent to a foreign helper, with a 5 ms settle excluded from timing | 128 | One helper-to-root wake |
| `timer_cancel` | Poll once and drop a batch of 65,536 preconstructed one-hour sleeps | 64 | One timer registered and cancelled |
| `timer_latency` | Wait for one 1 ms timer in a spawned consumer under 1024 persistent self-waking tasks | 256 | One timer consumer interval, including the requested delay |
| `ping_pong_contiguous`, `ping_pong_vectored` | One 64-byte request plus one 64-byte reply over a persistent loopback connection, using a single 64-byte or two 32-byte buffers | 32,768 each | One request and reply round trip |
| `connect_accept` | Concurrent dial and accept on an already bound IPv4 loopback listener | 8,192 | One established connection |

## Port adaptations

- Each process runs one selected io_uring case with a fixed repetition count
  and the original in-process timing boundaries. Criterion and the Tokio
  comparison rows were removed. The original binaries used the default global
  allocator, which this port retains. Repetition counts target approximately
  0.2–2 seconds of wall time and were selected before calibration.
- The source io_uring runtime polled the root and its ordinary tasks on one
  worker. Both A and B default to two workers. The port selects one through
  `iouring::Config::with_worker_threads(1)` and uses the public runtime,
  spawner, clock, and network traits throughout. Both A and B expose
  `commonware_runtime::iouring` on Linux without the original `iouring` feature.
- Network rows retain 30-second connect and read/write timeouts, default
  TCP_NODELAY and zero linger, and the original persistent versus per-iteration
  connection lifetime. Both revisions apply the configured I/O timeout to
  accept readiness waits. Neither selected network row overrides the
  default 1024-entry ring.
- Ready-task, self-wake, foreign-wake, and ping-pong rows clock the whole
  workload loop once per process. Parked-wake clocks only the interval from
  the helper timestamp immediately before wake through the root's next
  future poll. Timer cancellation excludes allocation and construction before
  each batch. Timer latency starts in the consumer's first poll. Connection
  establishment excludes socket teardown.

## Native host requirements

A and B document Linux 7.0 or newer. A Linux AArch64 7.2 runner probe verified
ring setup using the runtime flags and verified an `IORING_OP_FUTEX_WAIT`
completion. The same runner returns `ENOSYS` for native `futex_wait` syscall
455. The raw evidence lives in `/workspace/perf/diagnostics/probe.log`.

A and B use the native thread wait once a worker is fully idle and use their
ring for waits with unfinished I/O. After a thread wait error the runtime
rechecks work in userspace. A numeric `parked_wake` result on this host can
therefore measure the polling fallback. Native parked-wake latency requires a
host that allows thread `futex_wait`. Even on that host, the benchmark's 5 ms
settle is evidence of an opportunity to park. It cannot establish that every
wake found the runtime blocked. Either `foreign_wake` width can also attempt
thread parking as runnable tasks drain, and its result describes handoffs
under the host's wait behavior.

## Source provenance

The following are blob IDs at the source commit. The retrieved bytes matched
these IDs. Each group is under `runtime/src/`.

| Original path | Blob |
| --- | --- |
| `iouring/benches/spawn_join.rs` | `1cd821fca207b345f0baa3afcd25ad1ffbc8a970` |
| `iouring/benches/self_wake.rs` | `081207ffe02513d65291c86b4f9d9e5f208be7a3` |
| `iouring/benches/foreign_wake.rs` | `c0cdb95b518cba62bcae6a6617bb9ddb163db225` |
| `iouring/benches/parked_wake.rs` | `5c8120cce8df040396f071087fb30deee2f4286a` |
| `iouring/benches/timer_cancel.rs` | `57c54f283c6a389c1f964d02cfbe2c0f9d0a0c60` |
| `iouring/benches/timer_latency.rs` | `0a8cadfb9a56cb7e05997f3ff0ca93eeba5e11d6` |
| `iouring/benches/support.rs` | `95708a84cbaae4d20dd61a39126137eaccad5ae7` |
| `iouring/benches/bench.rs` | `d90c9b5031219a7266cc17b986be0125322ca402` |
| `network/benches/ping_pong.rs` | `a21703356bbaea70ae067b349fef263c96b29dfb` |
| `network/benches/connect_accept.rs` | `b5c27a4433289b462a5434daf614695198cd7fdf` |
| `network/benches/support.rs` | `c664853b4c4248bd218960229bd25b81fade3d52` |
| `network/benches/bench.rs` | `60fe405aeb84cd7f550d859b0d7f4078473595d8` |
