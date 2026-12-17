# commonware-runtime

[![Crates.io](https://img.shields.io/crates/v/commonware-runtime.svg)](https://crates.io/crates/commonware-runtime)
[![Docs.rs](https://docs.rs/commonware-runtime/badge.svg)](https://docs.rs/commonware-runtime)

Execute asynchronous tasks with a configurable scheduler.

## Panics

Tokio and io_uring abort the process on an escaping task panic. With unwinding
enabled, the deterministic runner lets an uncaught panic end the run so the
test harness can report it. See the [panic policy](https://docs.rs/commonware-runtime/latest/commonware_runtime/#panics).

When upgrading, remove `with_catch_panics`, `catch_panics` and matches on
`Error::Exited`. Return a `Result` for recoverable task failures. To isolate a
panicking library in an unwind build, catch inside the task around the library
call and discard the failed state. An async catch around polling does not
protect construction or destruction outside that poll.

## Status 

Stability varies by primitive. See [README](https://github.com/commonwarexyz/monorepo#stability) for details.