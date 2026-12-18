# Deterministic runtime testing

Use the deterministic runtime for async protocol tests. It makes scheduling, time, failure injection, and state recovery reproducible. Use `commonware_utils::test_rng()` for test data; for independent streams use `TestRng::new(seed)`.

## Basic async test

```rust
#[test]
fn test_async_behavior() {
    let runner = deterministic::Runner::seeded(42);
    runner.start(|context| async move {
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

In an unwind build, a child panic fails the deterministic run by default, even
if the caller dropped its handle.

```rust
#[test]
#[should_panic(expected = "invalid state")]
fn invalid_state_ends_run() {
    deterministic::Runner::default().start(|ctx| async move {
        drop(ctx.child("worker").spawn(|_| async { panic!("invalid state") }));
        std::future::pending::<()>().await;
    });
}
```

For simulations that need to keep running after a spawned task panics, use
`deterministic::Config::new().with_catch_panics(true)`. A panic during a task
poll resolves its handle with `Err(Error::Exited)`. This applies to every
spawned task, so check the expected failure explicitly. A root panic still
fails the run, which returns no checkpoint.

To model an entire host failing, use `Runner::orchestrate` and call `Host::crash`
from outside the target host. Use `Host::restart` to recover its durable state.

Tokio and io_uring abort the process on an escaping task panic. Test these
failures in a subprocess. See `src/utils/guard/tests.rs` for the shared cases.
An application built with `panic = "abort"` also aborts on the deterministic
runner, including inside `catch_unwind`. Cargo's ordinary test harness uses
unwinding, so exercise abort builds with a separately built binary.
