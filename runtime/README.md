# commonware-runtime

[![Crates.io](https://img.shields.io/crates/v/commonware-runtime.svg)](https://crates.io/crates/commonware-runtime)
[![Docs.rs](https://docs.rs/commonware-runtime/badge.svg)](https://docs.rs/commonware-runtime)

Execute asynchronous tasks with a configurable scheduler.

## Panics

Tokio and io_uring abort the process on an escaping task panic. With unwinding
enabled, the deterministic runner lets an uncaught panic end the run so the
test harness can report it. See the [panic policy](https://docs.rs/commonware-runtime/latest/commonware_runtime/#panics).

## Status 

Stability varies by primitive. See [README](https://github.com/commonwarexyz/monorepo#stability) for details.