# Optimization loop 2 (perf available): shared conventions

## Baseline and arms
- K = top of the stack, #5968 `yukpvrzv` ab38f5b04a8a00f1d6f1b3361af4309768f219fc (branch andre/iouring-inline-hot-path). Its production code equals the C12 build: /workspace/perf/build/C12-3f287b97a39f13f99e1389ad46f2a239439f6b38/target/release/{perf-micro,perf-pressure,perf-storage} (perf-micro verified byte-identical to a build of #5968).
- A = main 7d01f03b8: /workspace/perf/build/A-7d01f03b8f3859e2a17ac214a5a1aa7f460c2b85/target/release/{perf-micro,perf-pressure,perf-storage}.
- Benchmarks: /workspace/perf/micro (perf-micro --list), /workspace/perf/pressure, stock storage (perf-storage); cases and invocation in /workspace/perf/REPORT.md, REPRODUCE.md and measure.py --list.
- Previous loop: /workspace/perf/opt/{ROUND1.md,C12-MATRIX.md,ROUND2.md}, /workspace/perf/opt/opus/FINDINGS.md, /workspace/perf/opt/astra/REPORT.md. Those timings were taken with futex2 blocked; parked and foreign wakes now take the real sleeping path, so re-measure before relying on them.

## Machine
- Neoverse-V2 (Graviton4), 32 cores, no SMT, one NUMA node, L3 36 MiB shared. Native futex2 works (all 1620 runtime lib tests pass at K).
- perf 6.12, perf_event_paranoid = 1: per-process sampling and counting, user and kernel. Not available: system-wide (-a), tracepoints (sched:*, syscalls:*), SPE.
- Counters: cycles, instructions, branches, branch-misses, L1-dcache-load-misses, stall_frontend, stall_backend, cache and TLB events (perf list). At most six programmable counters at once: split groups to avoid multiplexing (perf prints a percentage when it multiplexes).
- Demangle with rustfilt (/usr/local/cargo/bin/rustfilt): perf report ... | rustfilt.
- Release builds have no frame pointers: use --call-graph dwarf, or a separate attribution-only build with -C force-frame-pointers=yes (it changes codegen, so never time it).
- For self costs use --no-children with -g none; some DWARF samples carry no unwound frames, so check that leaf periods add up before trusting a call-graph parser.

## Environment and isolation
- export PATH=/usr/local/cargo/bin:/home/dale/.local/bin:/usr/local/bin:/usr/bin:/bin CARGO_HOME=/usr/local/cargo RUSTUP_HOME=/usr/local/rustup; unset RUSTC_WRAPPER  (the kache compiler-cache shims are on the default PATH; never use them here).
- Toolchains: stable 1.100.1 (builds), 1.100.0 (clippy), nightly-2026-11-12 (rustfmt).
- CPU sets during analysis: Opus 0-7, Astra 8-15, Mythos 16-23, Sol 24-31. Pin every build, test and measurement to your set (taskset -c ..., cargo -j 8, nextest -j 8). Instruction counts and profiles are valid under this sharing; wall-clock timing is not, so only Sol times, in rounds the root schedules while everyone else is paused.
- Prototypes: git archive of ab38f5b04a into /workspace/perf/opt2/<you>/..., a fresh target dir per variant (a copied target dir reuses stale rlibs), patches in git-apply format against ab38f5b04a, applied with patch -p1. Never touch jj workspaces, bookmarks or branches.

## Rules for a candidate
1. Behavior preserving: same observable behavior, orderings, side effects and panics. A change to atomic orderings, fences, the task state protocol, the idle/park protocol or io_uring submission semantics is a "protocol" candidate: it needs a written argument naming the invariant, the Loom models that cover it (and a new model if none does), and gets a separate panel review.
2. The stack's design goal is one owner per invariant behind a narrow API. Say so if a candidate widens an API or reaches across owners.
3. Evidence: perf stat on the cases it targets, K against candidate, at least 5 runs each on your CPU set (instructions/op, cycles/op, IPC, plus the counter that explains the change), and the profile of the symbols it targets before and after. Then a broader check that it does not cost instructions elsewhere (the other cases in your area).
4. Gates before handing a candidate to timing: build, clippy 1.100.0 --all-targets -D warnings, and the runtime lib suite natively (cargo nextest run -p commonware-runtime --lib; all pass at K).
5. The owner's #5634/#5910 port sits on top of #5968 (unpushed): it changes Pool::place/enqueue_spawned, Shift::step (a held runnable), Queues::steal/has_work, Idle::kick_if/kick_fenced and cache domains, and Global::take's busy share. Prefer candidates that do not fight it, and name any overlap.


## Measurement notes added during the loop (from Mythos and Sol)
- Hardware counters slow every context switch about tenfold on this host (likely the hypervisor saving the PMU on each switch). foreign_wake_1 goes from about 2.5 µs per handoff plain to about 41 µs under perf stat with cycles and instructions; parked_wake from about 5 µs to 22 µs. So a case that sleeps runs differently under hardware counters: its spin-or-park outcomes and instruction counts change. Never time under hardware events, and treat counter numbers for cases with context switches (foreign_wake_1, parked_wake, global-transfer, fan-out, idle-conns, timer_latency) as describing a different workload. Count their syscalls with an interposer (/workspace/perf/opt2/mythos/tools/sysc.c) or software events instead.
- Only about three hardware events count at full coverage at once here: use instructions:u, cycles:u and one more, and check perf's percentage column.
- parked_wake reports the mean of 128 wakes, and the host has rare 0.1 to 4 ms wakes, so one run can read 20 times the typical 5 µs. Compare medians across processes; never read a single run.
