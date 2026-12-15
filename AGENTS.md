# Commonware agent guidance

Commonware is a Rust workspace of high-performance distributed-systems primitives for adversarial environments. Make the smallest complete change that solves the task, and follow nearby code before introducing a new pattern.

## Non-negotiable design constraints

- Treat every externally supplied value as adversarial.
- Correctness is the top priority. Maintainability and style are important, but should not be detrimental to performance.
- Protocol primitives must remain runtime-agnostic. Do not introduce direct `tokio` usage outside runtime-owning code, runtime utilities, command-line paths, benches, or tests. Use the traits in `runtime/src/lib.rs` instead.
- Use `commonware_macros::select!` for concurrent operations. Async trait methods return `impl Future<Output = ...> + Send`; add `Send + 'static` bounds where required.
- Implement core mechanisms and algorithms inside the workspace rather than adding a dependency for them. On hot paths, prefer `Bytes`, cheap `Arc` clones, and static dispatch over allocations and dynamic dispatch.
- Use `commonware_codec::Buf` to read serialized values and `bytes::Buf` (`use bytes::Buf as _` when both are in scope) for raw I/O, encoding, or hashing. Follow `# Decode Inputs` (`Input`, `Viewing`, `Copying`) and `# Size Bounds` (maximum scalar and length-prefix widths) in [the codec docs](codec/src/lib.rs).
- Namespace strings must be globally unique and have the form `_COMMONWARE_<CRATE>_<OPERATION>`. Changing one is a breaking change.
- Keep unsafe code minimal, prefer safe abstractions, and document every unsafe block with `// SAFETY:`.

## Public API and compatibility

All public APIs need a stability annotation. Use `#[stability(LEVEL)]`, `stability_scope!`, or `stability_mod!`; exported macros need the manual `cfg` form in [the macros docs](macros/src/lib.rs).

- New code is `ALPHA` unless a maintainer asks for `WIP`. Repository builds include `WIP` by default; consumer builds start at `ALPHA`. If you override `RUSTDOCFLAGS`, include `--cfg commonware_stability_WIP` to document `WIP` items.
- Below `BETA`, you may break APIs and wire or storage formats; do not add compatibility shims. At `BETA` and above, wire and storage changes require a migration path.
- Add codec conformance coverage for new encoded public types, and regenerate fixtures only for deliberate format changes.

Document public APIs. Keep comments concise, above the code they explain, and use plain ASCII characters. Do not write comments that narrate a change or describe implementation-specific behavior on a trait definition.

## Tests and validation

Use `just` commands, which run tests through `nextest`. Start with the narrowest useful check:

```bash
just test -p <crate> <test_name>  # focused iteration
just test -p <crate>              # changed crate
just clippy -p <crate>            # changed crate linting
just check-stability -p <crate>   # after public API changes
just lint                         # workspace-wide lint, docs, and stability checks
just pre-pr                       # before opening a PR
```

Avoid a workspace build or test unless the change needs it. For platform-specific runtime changes, also run the applicable io_uring checks on Linux. Run `just udeps` after dependency changes, the affected WASM build after changes to a crate or workspace dependency built by the `WASM` job of `.github/workflows/fast.yml`, and `just test-no-std` after changes to crates with a `std` feature. After adding unsafe code, place its tests in the `miri` test group (`#[commonware_macros::test_group("miri")]` on the test module or function) and run `just miri -p <crate>`.

Async protocol tests must use the deterministic runtime. Use `commonware_utils::test_rng()` or `TestRng::new(seed)` rather than entropy-backed RNGs. Test recovery and malicious-input paths where they apply.

## Local conventions

- Keep `mod.rs` minimal, use `cfg_if!` for platform-specific implementations, and put imports at module scope.
- Use `thiserror` for error types.
- Label runtime actors with `context.child(...)`; use `context.shared(true).spawn()` for short blocking work and `context.dedicated().spawn()` for long-lived blocking work.
- Per-peer gauges report current state: remove a peer's entry when that state ends. Per-peer counters record history and keep their entries.
- When diagnosing a bug, add a failing test before claiming the cause.
- Async storage mutations consume the handle or runtime writer and return it on success, so an error or a dropped future destroys it. A method may borrow when failure leaves the receiver unchanged or permanently failed; synchronous non-I/O methods borrow. A failed storage mutation is fatal: do not reuse the instance or report its post-failure state as a defect.

## Task-specific guides

Read the relevant guide only when the task needs it:

- [Contributor workflow](CONTRIBUTING.md#development-workflow)
- [Toolchain policy](CONTRIBUTING.md#toolchain-policy)
- [Benchmark authoring](CONTRIBUTING.md#benchmark-authoring)
- [Tracing spans](CONTRIBUTING.md#tracing-spans)
- [Deterministic runtime and recovery tests](runtime/TESTING.md)
- [Simulated network tests](p2p/TESTING.md)
- [Storage tests](storage/TESTING.md)
- [Conformance tests](conformance/TESTING.md)

The root [README](README.md) lists primitives, examples, stability-level definitions, and product documentation.
