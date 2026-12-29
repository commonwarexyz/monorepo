# Deterministic runtime testing

Use the deterministic runtime for async protocol tests. It makes scheduling, time, failure injection, and state recovery reproducible. Use `commonware_utils::test_rng()` for test data; for independent streams use `TestRng::new(seed)`.

## Basic async test

```rust
#[test]
fn test_async_behavior() {
    let runner = deterministic::Runner::seeded(42);
    runner.test(|context| async move {
        let handle = context.child("worker").spawn(|context| async move {
            context.sleep(Duration::from_secs(1)).await;
        });

        context.sleep(Duration::from_millis(100)).await;

        select! {
            result = handle => { /* handle result */ },
            _ = context.sleep(Duration::from_secs(5)) => panic!("timeout"),
        }
    });
}
```

Label actors with `context.child("role")`. Use a seeded runner for repeatability and a timeout when testing a bounded operation:

```rust
let cfg = deterministic::Config::new()
    .with_seed(seed)
    .with_timeout(Some(Duration::from_secs(30)));
let runner = deterministic::Runner::new(cfg);
```

## Storage defaults

By default, deterministic storage reorders pending writes and resizes (`FaultConfig::reorder_rate = 0.5`) and randomly flushes or discards a dropped open's unsynced mutations on reopen (`FaultConfig::reopen_flush_rate = 0.5`).

- Do not assume a single `futures::poll!` reaches a sync gate or hook: loop with `reschedule().await` until the gate or hook fires.
- Tests that must pin call order, exact RNG draws, or deterministic audit hashes (such as conformance tests) can opt out with `FaultConfig::in_call_order()`.
- Each deferred write or resize yields an executor tick, which advances simulated time in large write loops.

## Recovery

Use `start_and_recover` to exercise unclean shutdown and restart paths:

```rust
let mut checkpoint = None;
loop {
    let runner = if let Some(checkpoint) = checkpoint.take() {
        deterministic::Runner::from(checkpoint)
    } else {
        deterministic::Runner::timed(Duration::from_secs(30))
    };

    let (complete, next_checkpoint) = runner.start_and_recover(f);
    if complete {
        break;
    }
    checkpoint = Some(next_checkpoint);
}
```

## Verification checklist

- Check determinism with `context.auditor().state()` when relevant.
- Monitor progress with supervisors or metrics rather than time alone.
- For shutdown, assert the task-prefix count becomes non-zero before shutdown and zero afterward.
- Run a scenario twice with the same seed when its state is meant to be deterministic.
- Include recovery cases when the changed component has those boundaries.

## Panics

Use `deterministic::Runner::test` for a single loopback host. In unwind builds,
a panic escaping a poll fails the test with its original payload, even from a
detached task. Use `#[should_panic(expected = "...")]` to check the message.

`Runner::test` runs the test body as a World controller. Its context binds to
IPv4 loopback or the wildcard address. Teardown revokes the host before
cancelling tasks, so destructors must not sample its RNG. The controller's
polls do not count as host task polls, and audit hashes can differ from
`Runner::start` even with the same seed.

Use `Runner::orchestrate` when a test needs to continue after a host fails.
Register `world.expect_panic(&host, "message")` before starting the workload.
The first matching task panic crashes that host and the receiver yields the
task label. The test fails if the expected panic never occurs. For probabilistic
faults use `world.watch_panic`, which also allows the host to finish normally.
Check that at least one crash occurred across the seeds you run.

Spawn the workload on the host. A future awaited directly by the controller
runs in the controller, even if it uses a host context. Only task polls can
trigger an expected crash. Factories, cancellation and shutdown remain fatal.
Hosts share a process, so a crash cannot undo mutations to shared application
state. A poll can drop its local variables as it unwinds, before the controller
revokes the host.

A panic escaping a `Strategy::spawn` or `Strategy::try_spawn` job aborts the
process even in a World. A host watch cannot intercept it, including when
the job runs inline.

On every backend, `Runner::start` aborts the process on an escaping task panic.
Run these tests with `just test` or `cargo nextest run` so each has its own
process. With plain `cargo test`, an abort ends the entire test binary and can
lose captured diagnostics. Use `cargo test -- --nocapture` to see the message.

Use a subprocess only when the test needs to observe process termination.
On Unix, use `commonware_invariants::assert_aborts` to check for `SIGABRT` and
the expected diagnostic. Give each case a distinct name, and skip subprocess
tests under Miri.

To inspect an application failure in an unwind build, catch it inside the
task and return a `Result`. Awaiting a task handle cannot catch its panic.
A catch around polling a future does not cover its construction or destruction
on cancellation.

Cargo's ordinary test harness uses unwinding. A separately built executable
with `panic = "abort"` terminates even inside an application-local catch.
