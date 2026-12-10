# io_uring parking and profiling on the benchmark runner

## Runtime paths at the two commits

The baseline is `7d01f03b8f3859e2a17ac214a5a1aa7f460c2b85` and the stack tip is `3f287b97a39f13f99e1389ad46f2a239439f6b38`. Paths below are relative to `runtime/src/iouring/` at each commit.

| Decision or ABI | Baseline source | Stack tip source |
| --- | --- | --- |
| After callbacks and messages, observe whether this worker's driver still owns unfinished logical requests. Completed outputs held for observers do not count. Runnable work, actionable staging, pending inbox or mailbox work, sequence movement, an expired deadline, or a successful final work search cause another turn before parking. | `runtime.rs:2375–2454`, `driver.rs:403–418` | `runtime.rs:1758–1835`, `sched/local.rs:515–541`, `engine/driver.rs:417–432` |
| When idle with unfinished requests, choose the ring park. If the driver can park, it arms the ring bit, queues opcode 51 against the exact post-arm word when it needs a new wait, and enters the ring. It can reuse a wait left queued until its CQE is reaped. A skipped park leads to nonblocking catch-up. If a deadline expires between scheduler and enter, the driver runs task work without waiting. | `runtime.rs:2456–2478`, `driver.rs:580–692`, `sys.rs:426–428,560–574` | `runtime.rs:1837–1857`, `engine/driver.rs:596–728`, `engine/sys.rs:426–428,560–574` |
| With no unfinished requests, spin unless the deadline is near. If the spin did not observe a wake or the deadline is near, arm the thread bit. An unchanged word and a future or absent deadline allow syscall 455, `futex_wait`, on a private 32-bit word with the thread mask. A timed call uses absolute `CLOCK_MONOTONIC`. | `runtime.rs:2479–2500`, `park.rs:173–188,480–573` | `runtime.rs:1858–1879`, `engine/park.rs:168–183,494–587` |
| Syscall 455 returning `ENOSYS` takes the unexpected-error path. It emits a warning, returns `None` without a sleep duration, drops the guard that clears the arm, and resumes the worker loop. There is no ABI fallback or cached disable. An otherwise idle worker can repeat this cycle until notified or the timer becomes due. | `park.rs:281–290,574–588`, `runtime.rs:2488–2508` | `engine/park.rs:295–304,588–602`, `runtime.rs:1867–1887` |
| Both kinds of park are notified through legacy `SYS_futex` (98 on arm64) with `FUTEX_WAKE_BITSET | FUTEX_PRIVATE_FLAG`, count one and the matching bit. `EINTR` retries. Other errors, including a hypothetical wake `ENOSYS`, panic. The production parker has no call to 449, 454 or 456. | `park.rs:662–717` | `engine/park.rs:676–731` |
| Ring setup or enter propagates an unexpected syscall error. An unsupported ring-wait CQE (such as `-EINVAL`) also fails explicitly as it is validated. The driver accepts ring-wait CQE results corresponding to success, mismatch, cancellation or allocation pressure. | `sys.rs:1109–1128`, `driver.rs:682–692,983–996` | `engine/sys.rs:1109–1128`, `engine/driver.rs:718–728,772–785` |

## Measured environment

- Linux `7.2.13-18.154.amzn2027.aarch64`. Ring setup succeeds with default flags and with the runtime's `SINGLE_ISSUER | DEFER_TASKRUN | NO_SQARRAY | SQ_REWIND` (`0x113000`). Registering the opcode probe reports 51–53 supported. The independent C probe queued a private 32-bit futex SQE with the runtime's ring bitset (2), got zero wakes with the thread bitset (1) and one wake with the matching bitset. A `GETEVENTS | NO_IOWAIT` enter returned the expected CQE with result 0.
- Native syscall 449 (`futex_waitv`), 454 (`futex_wake`), 455 (`futex_wait`) and 456 (`futex_requeue`) each return `ENOSYS`. Both matching and mismatching 455 calls return it. Legacy 98 returns the expected `EAGAIN` on a mismatch, `ETIMEDOUT` on a matching timed wait and zero wakes without a waiter. There is one active seccomp filter with no effective capabilities. The observed pattern is consistent with syscall filtering. The filter itself was not inspected. Syscall definitions are in `/usr/include/asm-generic/unistd.h:270,614,759–764,811–826`.
- No `perf`, `strace` or `bpftrace` was on PATH. Direct `perf_event_open` returned `EPERM` for software task-clock, hardware cycles and hardware instructions in all three modes (self userspace only, self including kernel, and CPU-wide). `perf_event_paranoid` is 2 and `/sys/kernel/tracing` has no exposed tracefs entries.
- An in-process `ITIMER_PROF`/`SIGPROF` test attributed 99–100 interrupted userspace PCs over about one CPU second to two known hot functions, with a requested 1 ms interval. The test uses one pinned thread. This verifies userspace leaf attribution only. A process-wide timer delivers process signals in threaded code, so the smoke test does not establish fair per-worker attribution. `getrusage` user/system CPU and voluntary/involuntary context-switch deltas are available for aggregate accounting. The sampler was run separately from the capability and CPU-load checks.
- Neoverse-V2, 32 online cores (one logical CPU per core), one NUMA node. Affinity to CPU 0 and back to CPUs 0–31 worked. Cgroup `cpu.max` is `max 100000` with no observed throttling. The latest 3-second `/proc/stat` sample was 0.6% busy across all CPUs, 2.9% on the busiest cores and 0.0% steal in the sample. These are point-in-time observations. File descriptor soft and hard limits were 1,048,576. The ephemeral port range was 32,768–60,999.

## Scope of the benchmark results

- Busy compute or I/O paths and the ring wait itself are executable. A benchmark with spare workers, timer-only gaps, idle wakeups or startup/teardown gaps can also execute the affected 455 path. Continued I/O on one worker says nothing about how another parks. Same-runner A/B measurements capture the build difference under this runner's wait behavior. Idle wake latency, CPU use and mixed-workload scaling require native 455 support for production-parking conclusions. A userspace profile of this runner can include the retry and warning path, while the amount of logging work depends on the subscriber/filter.
- The SQ size in both revisions caps submissions per enter, rounds up to a power of two up to 32,768 and gives CQ capacity twice the SQ size. The storage admission limit is separate and per worker. The runtime imposes no corresponding network in-flight cap. CQ overflow and storage-device behavior therefore depend on the run's ring size, worker count and storage depth. Both revisions cap individual read/write/send/recv SQE lengths at 2,147,483,647 bytes, and file read/write may be further shortened by kernel `MAX_RW_COUNT` (`7d01f03b8:runtime.rs:374–405`, `3f287b97a39f:runtime.rs:383–414`, and `sys.rs:189–204` or `engine/sys.rs:189–204`, respectively).
- Keep the same CPU placement, worker count, ring/storage depths, workload and logging across comparable runs. Use a separate run for profiling. Neither the raw ring probe nor the synthetic sampler measures any runtime workload.

## Reproduction

From the repository root, run `bash perf/diagnostics/run.sh`. Small probe binaries are compiled in a temporary subdirectory and cleaned on exit. Use `DIAG_CPU=<cpu>` to pick the CPU for the one-thread sampler. The output is recorded in [probe.log](probe.log), [sigprof.log](sigprof.log) and [host.log](host.log). The native probe uses bounded waits and never waits indefinitely for a CQE.

For a read-only source check from the repository root:

```bash
git grep -nE 'needs_kernel|SYS_FUTEX_WAIT|FUTEX_WAKE_BITSET|ring futex wait failed' \
  7d01f03b8 3f287b97a39f -- runtime/src/iouring
git show 7d01f03b8:runtime/src/iouring/park.rs | nl -ba | sed -n '480,589p'
git show 3f287b97a39f:runtime/src/iouring/engine/park.rs | nl -ba | sed -n '494,603p'
```
