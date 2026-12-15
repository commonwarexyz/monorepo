# Commonware agent guidance

Commonware is a Rust workspace of high-performance distributed-systems primitives for adversarial environments. Make the smallest complete change that solves the task, and follow nearby code before introducing a new pattern.

## Non-negotiable design constraints

- Treat every externally supplied value as adversarial.
- Correctness is the top priority. Maintainability and style are important, but should not be detrimental to performance.
- Protocol primitives must remain runtime-agnostic. Do not introduce direct `tokio` usage outside runtime-owning code, runtime utilities, command-line paths, benches, or tests. Use the traits in `runtime/src/lib.rs` instead.
- Use `commonware_macros::select!` for concurrent operations. Async trait methods return `impl Future<Output = ...> + Send`. Add `Send + 'static` bounds where required.
- Implement core mechanisms and algorithms inside the workspace rather than adding a dependency for them. On hot paths, prefer `Bytes`, cheap `Arc` clones, and static dispatch over allocations and dynamic dispatch.
- Use `commonware_codec::Buf` to read serialized values. Use `bytes::Buf` for raw buffer implementations and byte-stream inputs to I/O, encoding, or hashing (import as `Buf as _` when its cursor methods must be in scope alongside codec `Buf`). Follow `# Decode Inputs` (`Input`, `Viewing`, `Copying`) and `# Size Bounds` (scalars and length prefixes contribute their maximum encoded widths) in [the codec docs](codec/src/lib.rs).
- Namespace strings must be globally unique and have the form `_COMMONWARE_<CRATE>_<OPERATION>`. Changing one is a breaking change.
- Keep unsafe code minimal, prefer safe abstractions, and document every unsafe block with `// SAFETY:`.

## Public API and compatibility

All public APIs need a stability annotation. Use `#[stability(LEVEL)]`, `stability_scope!`, or `stability_mod!`. For `#[macro_export]` macros, use the manual `cfg` form under `# Limitation` in the [`stability` docs](macros/src/lib.rs).

- New code is `ALPHA` unless a maintainer asks for `WIP`. By default, repository builds include `WIP` and consumer builds omit it. If you override `RUSTDOCFLAGS`, include `--cfg commonware_stability_WIP`. Only `commonware-macros` rejects a missing stability cfg, so rustdoc can omit `WIP` items from other crates without an error.
- Below `BETA`, you may break APIs and wire or storage formats, so do not add compatibility shims. At `BETA` and above, wire and storage changes require a migration path.
- Add codec conformance coverage for new encoded public types, and regenerate fixtures only for deliberate format changes.

Document public APIs. Keep comments concise, above the code they explain, and use plain ASCII characters. Do not write comments that narrate a change or describe implementation-specific behavior on a trait definition.

## Tests and validation

Use `just` commands, which run tests through `nextest`. Start with the narrowest useful check:

```bash
just test -p <crate> <test_name>  # focused iteration
just test -p <crate>              # changed crate
just clippy -p <crate>            # changed crate linting
just check-stability              # after public API changes
just lint                         # workspace-wide lint, docs, and stability checks
just pre-pr                       # before opening a PR
```

Avoid a workspace build or test unless the change needs it. For platform-specific runtime changes, also run the applicable io_uring checks on Linux. Run `just udeps` after dependency changes and `just test-no-std` after changes to crates with a `std` feature. After you change a crate, run each build in the `WASM` job of `.github/workflows/fast.yml` that compiles it, directly or as a workspace dependency. For unsafe code, put `#[commonware_macros::test_group("miri")]` on a library unit test (above `#[test]` and other test attributes) or on an inline test module (below `#[cfg(...)]`). Run `just miri -p <crate>` with the features that enable the code. For `bcmalloc` and `parallel`, use the Miri commands in `.github/workflows/slow.yml` without `--partition` and its argument.

Async protocol tests must use the deterministic runtime. Use `commonware_utils::test_rng()` or `TestRng::new(seed)` rather than entropy-backed RNGs. Test recovery and malicious-input paths where they apply.

## Local conventions

- Keep `mod.rs` minimal, use `cfg_if!` for platform-specific implementations, and put imports at module scope.
- Use `thiserror` for error types.
- Label runtime actors with `context.child(...)`. Use `context.shared(true).spawn(...)` for short blocking work and `context.dedicated().spawn(...)` for long-lived blocking work.
- Remove a peer's gauge entry when the state it tracks ends (for example, when the peer leaves the tracked set, disconnects, or is unblocked). Keep per-peer counter entries because they record history.
- When diagnosing a bug, add a failing test before claiming the cause.
- Storage handles and runtime buffer writers take `self` on async mutations so an error or cancellation drops the owned handle. They return the handle on success unless the operation closes it. A method may borrow only if errors and cancellation leave the receiver unchanged or permanently failed. Synchronous methods that perform no I/O borrow. If a database mutation fails, discard that database instance and do not report its inconsistent state as a defect.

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
