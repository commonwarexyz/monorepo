# commonware-runtime

[![Crates.io](https://img.shields.io/crates/v/commonware-runtime.svg)](https://crates.io/crates/commonware-runtime)
[![Docs.rs](https://docs.rs/commonware-runtime/badge.svg)](https://docs.rs/commonware-runtime)

Execute asynchronous tasks with a configurable scheduler.

## Panics

Tokio and io_uring abort the process if a panic escapes a task. In unwind builds,
the deterministic runner fails the run by default. Simulations can opt into
catching spawned task panics with `with_catch_panics(true)`.
See the [panic policy](https://docs.rs/commonware-runtime/latest/commonware_runtime/#panics).

## Status 

Stability varies by primitive. See [README](https://github.com/commonwarexyz/monorepo#stability) for details.