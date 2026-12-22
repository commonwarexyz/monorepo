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

To crash one host on a storage fault, use `Runner::orchestrate`. Call
`ctx.storage().park_on_fault()` once for the target host, set the fault rates,
and run the workload in host tasks. A call that hits an injected fault stays
pending. Await the receiver outside the host and call `Host::crash`. After
`Host::restart`, clear the inherited fault rates or call `park_on_fault()` again.

## Verification checklist

- Check determinism with `context.auditor().state()` when relevant.
- Monitor progress with supervisors or metrics rather than time alone.
- For shutdown, assert the task-prefix count becomes non-zero before shutdown and zero afterward.
- Run a scenario twice with the same seed when its state is meant to be deterministic.
- Include recovery cases when the changed component has those boundaries.

## Panics

On every runner, a panic that escapes a task aborts the process. Run tests
with `just test` or `cargo nextest run` so each test runs in its own process.
With plain `cargo test`, an abort ends the whole test binary and can lose
captured diagnostics. Use `cargo test -- --nocapture` to see the panic message.

For an expected failure, run the test in a child process. On Unix,
`#[commonware_macros::should_abort]` checks for `SIGABRT` and optionally
matches the diagnostic on standard error.

```rust
#[commonware_macros::should_abort(expected = "invalid state")]
fn invalid_state_aborts() {
    use commonware_runtime::{Runner as _, Spawner as _, Supervisor as _, deterministic};

    deterministic::Runner::default().start(|ctx| async move {
        drop(ctx.child("worker").spawn(|_| async { panic!("invalid state") }));
        std::future::pending::<()>().await;
    });
}
```

To inspect an application failure in an unwind build, catch it inside the
task and return a `Result`. A catch around the runner or a task handle cannot
intercept an escaping task panic. A catch around polling a future does not
cover its construction or destruction on cancellation. Use `#[should_panic]`
for ordinary panics outside a run, such as invalid configuration.

Cargo's ordinary test harness uses unwinding. A separately built executable
with `panic = "abort"` terminates even inside an application-local catch.
