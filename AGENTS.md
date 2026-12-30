# Commonware agent guidance

Commonware is a Rust workspace of high-performance distributed-systems primitives for adversarial environments. Make the smallest complete change that solves the task, and follow nearby code before introducing a new pattern.

## Non-negotiable design constraints

- Treat every externally supplied value as adversarial.
- Correctness is the top priority. Maintainability and style are important, but should not be detrimental to performance.
- Protocol primitives must remain runtime-agnostic. Do not introduce direct `tokio` usage outside runtime-owning code, runtime utilities, command-line paths, benches, or tests. Use the traits in `runtime/src/lib.rs` instead.
- Use `commonware_macros::select!` for concurrent operations. Async trait methods return `impl Future<Output = Result<T, Error>> + Send`; add `Send + 'static` bounds where required.
- Implement core mechanisms and algorithms inside the workspace rather than adding a dependency for them. On hot paths, prefer `Bytes`, cheap `Arc` clones, and static dispatch over allocations and dynamic dispatch.
- Use `commonware_codec::Buf` for generic readers of serialized values and their decoding helpers, including fixed-size reads and length or padding validation. Use `Input` at input-conversion entry points, then preserve codec `Buf` internally. Decode owned buffers by value. Use `Viewing` to borrow `Bytes` while preserving shared storage for retained fields. Use `Copying` for borrowed byte slices. Retained byte fields decoded through it allocate and copy.
- Use `bytes::Buf` for raw buffer implementations and byte-stream inputs to I/O, encoding, or hashing. Import it as `Buf as _` when its cursor methods must be in scope alongside codec `Buf`.
- Follow the Size Bounds policy in [the codec docs](codec/src/lib.rs). Scalars and length prefixes contribute their encoded types' maximum widths even when validation restricts their values. Caller-supplied limits bound variable contents.
- Keep implementation details behind their trait. A caller must not recompute what an implementation does internally, such as its framing overhead, packing or limits, even if the numbers match today. Pass what the caller knows through the trait and let the implementation decide, or have the trait return the answer.
- Namespace strings must be globally unique and have the form `_COMMONWARE_<CRATE>_<OPERATION>`. Changing one is a breaking change.
- Keep unsafe code minimal, prefer safe abstractions, and document every unsafe block with `// SAFETY:`.

## Storage failure invariants

Apply these rules at every storage boundary. Raise any proposed exception with a maintainer.

- **Storage failures are fatal.** Propagate read, write, sync and stored-data validation errors with their cause intact. The data owner panics on failures it receives, including during shutdown. This applies equally to cache fills, prefetches and peer requests. Never turn a failure into a miss, retry it through another path or log and continue.
- **Expected absence is a result.** Decide from in-memory bounds and published state whether data is pruned, unwritten or outside a reader's view. Return `Ok(None)` or a dedicated error for these cases and for out-of-range peer requests.
- **Do not retry storage reads.** Choose the snapshot before reading. A genuine miss may fall back to another source only when the API requires data outside that view.
- **Shutdown is not a failure.** Use `is_closed_or_aborted` to recognize interrupted operations and stop quietly. Never vote, deliver, acknowledge or reply based on interrupted work. Cancellation does not require draining outstanding operations or polling other handles for errors. When combining concurrent operations, returning the first error is sufficient unless the API explicitly requires otherwise.
- **Recovery may truncate only an unacknowledged torn tail.** Propagate read errors and damage to durable data.
- **A failed mutation consumes its handle.** Discard that instance. Do not report its inconsistent state as a defect. Dropping a sync handle does not establish durability. A retained store must still honor its durability guarantees.

## Secret wiping invariants

Apply these rules wherever code handles a key, a seed or anything derived from one. The entry points that meet them are the ones listed in `cryptography/wiping/src/cases.rs`. Wrap any other entry point in a change made for that purpose. Raise any proposed exception with a maintainer.

- **Secrets are read inside a scrub.** `secret::scrubbed` runs a closure with a token and then clears the stack below it. Every function that reads or derives a secret and does not scrub itself takes that token, so it cannot run outside a scrub or on another thread. A public function without a token parameter that works on a secret calls `scrubbed` once per secret phase and passes the token down. Add it to `cryptography/wiping/src/cases.rs`. There are two exceptions, and the docs of `SecretHasher` and `Transcript` name the scrub that the caller adds. One is `Hasher::update`, because public hashing shares it. The other is a call that a caller repeats for each piece of data: `Transcript::commit`, `Transcript::append` and reads from the stream that `Transcript::noise` returns. An entry point that calls another one is still correct but pays for both scrubs, so share a helper that takes the token where the cost matters. The guarantee covers builds with `opt-level` 1 and above.
- **Size the scrub above the measured depth.** Use at least 1.35 times the deepest stack use across `opt-level` 1 to 3, every SIMD backend, the MSRV and stable. Measure on both sides of every length that selects another size, with the whole input in one slice and in several. Keep the size close to the minimum, since a short operation can spend more time on the scrub than on its own work.
- **Run the check on Linux.** `just test-wiping` runs every case with several secrets. It fails if a byte on the stack differs between secrets at a position that repeats, or if a scrub clears less than 1.35 times the stack that its operation used. Add `--no-capture` to print both numbers. `just test` runs the same tests without the size check. Calls use the most stack at low levels, so also run it with `--release --config profile.release.opt-level=1` and again with 2. It is a regression test for the listed cases, not a proof for every input.
- **State that outlives a call is wiped on drop.** This covers keys, hasher state, transcripts, output readers and heap buffers. Allocate a heap buffer at its final size, because growing it can leave a copy behind.
- **Do not move secrets out of reach of a wipe.** Capture them by reference in the closure passed to `scrubbed`. Wipe an output in the place where the call returned it, because a move leaves a copy with the caller.
- **Keep wiping out of kernels and public paths.** Do not add wiping or a secret mode inside a kernel, and do not add either to an operation on public data. Hashing for Merkle trees must cost the same as it would without this section. A `Transcript` always counts as secret, whatever it absorbs.
- **Measure the cost in wall time.** Processors clear memory with instructions that take one step for many bytes, so instruction counts do not show what a scrub costs.

## Public API and compatibility

All public APIs need a stability annotation. Use `#[stability(LEVEL)]`, `stability_scope!`, or `stability_mod!`; exported macros require the manual `cfg(not(any(..., commonware_stability_RESERVED)))` form (`WIP` also requires `commonware_stability_WIP`).

- New code is `ALPHA` unless a maintainer asks for `WIP`. A normal build leaves `WIP` out, but builds, tests, and docs run inside this repository include it.
- If you set `RUSTFLAGS` or `RUSTDOCFLAGS` yourself, Cargo drops the repository's stability flag, so add `--cfg commonware_stability_WIP` to keep `WIP` or `--cfg commonware_stability_ALPHA` to build what users get.
- At WIP and ALPHA, breaking API, wire, and storage changes are allowed. Do not add compatibility shims.
- At BETA and above, wire and storage changes require a migration path.
- Run `just check-stability` and, when useful, `just unstable-public` after changing public APIs.
- Add codec conformance coverage for new encoded public types, and regenerate fixtures only for deliberate format changes.

Document public APIs clearly. Use `//!` for module docs, `///` for items, and include `# Examples` or `# Safety` where relevant. Keep comments concise, above the code they explain, and use plain ASCII characters. Do not write comments that narrate a change (e.g. "used to call bar() here") or describe implementation-specific behavior on a trait definition.

## Tests and validation

Tests run only on 64-bit targets. Assume a 64-bit `usize` in tests and omit pointer-width guards. Keep the width checks production code needs on supported targets.

### Toolchain policy

- Floating `stable`: builds and tests must pass before merging.
- Pinned MSRV: must pass before merging; the version lives in `Cargo.toml`.
- Floating `nightly` builds: informational; report and investigate failures.
- Required nightly tooling (Miri, dependency checks, API checks, coverage, and fuzzing) uses a pinned nightly; Dylint uses its own pinned compiler.
- Clippy/rustfmt: pin when needed to avoid lint and formatting churn. Keep all tooling pins in `.github/toolchains.toml` for local checks and CI.

Compiler upgrades are inputs CI should test immediately so we catch compatibility regressions when Rust releases ship.

Use `just` commands, which run tests through `nextest`. Start with the narrowest useful check:

```bash
just test -p <crate> <test_name>  # focused iteration
just test -p <crate>              # changed crate
just clippy -p <crate>            # changed crate linting
just lint                         # workspace-wide lint, docs, and stability checks
just pre-pr                       # before opening a PR
```

Avoid a workspace build or test unless the change needs it. For platform-specific runtime changes, also run the applicable io_uring checks on Linux. Run `just udeps` after dependency changes, the WASM build after cryptography/utils/storage changes, and `just test-no-std` after changes to crates with a `std` feature. After adding unsafe code, place its tests in the `miri` test group (`#[commonware_macros::test_group("miri")]` on the test module or function) and run `just miri -p <crate>`.

Async protocol tests must use the deterministic runtime. Use `commonware_utils::test_rng()` or `TestRng::new(seed)` rather than entropy-backed RNGs. Test recovery and malicious-input paths where they apply.

## Local conventions

- Keep `mod.rs` minimal, use `cfg_if!` for platform-specific implementations, and put imports at module scope.
- Use `thiserror` for error types.
- Label runtime actors with `context.child(...)`; use `context.shared(true).spawn()` for CPU-intensive work in async code.
- Per-peer gauges report current state, so remove a peer's entry when that state ends, such as when it leaves the tracked set, disconnects, or is unblocked. Per-peer counters record history and keep their entries.
- Benchmark names use `module_path!()` and the format `module::operation/key=value key=value`.
- When diagnosing a bug, add a failing test before claiming the cause.
- Storage handles and runtime writers take `self` on asynchronous methods that mutate storage and return it on success, so an error or a dropped future destroys it. A method may borrow instead when a failure leaves its receiver unchanged or permanently failed. Synchronous methods that perform no I/O borrow.

## Task-specific guides

Read the relevant guide only when the task needs it:

- [Contributor workflow](CONTRIBUTING.md#development-workflow)
- [Benchmark authoring](CONTRIBUTING.md#benchmark-authoring)
- [Tracing spans](CONTRIBUTING.md#tracing-spans)
- [Deterministic runtime and recovery tests](runtime/TESTING.md)
- [Simulated network tests](p2p/TESTING.md)
- [Storage tests](storage/TESTING.md)
- [Conformance tests](conformance/TESTING.md)

The root [README](README.md) lists primitives, examples, stability-level definitions, and product documentation.
