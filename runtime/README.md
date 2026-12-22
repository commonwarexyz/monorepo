# commonware-runtime

[![Crates.io](https://img.shields.io/crates/v/commonware-runtime.svg)](https://crates.io/crates/commonware-runtime)
[![Docs.rs](https://docs.rs/commonware-runtime/badge.svg)](https://docs.rs/commonware-runtime)

Execute asynchronous tasks with a configurable scheduler.

## Panics

On every runner, `Runner::start` aborts the process if a panic escapes a root
or spawned task, including during cancellation or shutdown. In unwind builds,
applications can catch isolated failures inside a task. Deterministic tests can
use `Runner::test` or `Runner::orchestrate` to report poll panics to the test harness.
Set `panic = "abort"` in the application's deployment profile to terminate on any Rust panic.
See the [panic policy](https://docs.rs/commonware-runtime/latest/commonware_runtime/#panics).

## Status 

Stability varies by primitive. See [README](https://github.com/commonwarexyz/monorepo#stability) for details.