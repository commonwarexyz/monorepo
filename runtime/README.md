# commonware-runtime

[![Crates.io](https://img.shields.io/crates/v/commonware-runtime.svg)](https://crates.io/crates/commonware-runtime)
[![Docs.rs](https://docs.rs/commonware-runtime/badge.svg)](https://docs.rs/commonware-runtime)

Execute asynchronous tasks with a configurable scheduler.

## Panics

All runners abort the process if a panic escapes a root or spawned task,
including during cancellation or shutdown. Applications built with unwinding
can catch isolated failures inside a task. Set `panic = "abort"` in the
application's deployment profile to terminate on any Rust panic.
See the [panic policy](https://docs.rs/commonware-runtime/latest/commonware_runtime/#panics).

## Status 

Stability varies by primitive. See [README](https://github.com/commonwarexyz/monorepo#stability) for details.