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

Apply these rules wherever code holds a key, a seed, a share, a shared secret or a value derived from one. Raise any proposed exception with a maintainer.

- **A secret that outlives a call wipes itself on drop.** Keep it in `commonware_cryptography::Secret`, which holds the value in a heap block, wipes the block before freeing it and moves as a pointer. This covers keys, seeds, shares, shared secrets, transcripts, hasher and cipher state, output readers with their buffers, and key tables. A type that owns other memory wipes that memory in its own destructor, because `Secret` wipes only its block. Do not put a `Vec`, `String`, `Box` or `Bytes` inside a `Secret` (the `secret_heap` lint rejects it). In a type with `ZeroizeOnDrop`, the `unwiped_field` lint rejects a field that does not wipe itself and that the destructor neither assigns nor borrows mutably. It accepts a single word, a reference and a public key.
- **A working buffer is wiped before the function returns, also on unwind.** A named array, struct or vector that holds a secret or a value derived from one is a `zeroize::Zeroizing`, has a type that wipes itself on drop, or is borrowed by a `secret::WipeOnDrop`. Arm the guard before the first secret byte is written, or right after a callee returned the value. Wipe each buffer once, and wipe a plain array by assigning zeros behind one `zeroize::optimization_barrier`.
- **Do not move a secret to wipe it.** `Zeroizing::new(value)` and `Secret::new(value)` wipe the destination and leave the source as it was. Create the guard around zeros and fill it in place, or guard a borrow of a parameter or of a value that a callee returned. Return a secret as a `Secret` or a `Zeroizing`. The `moved_secret` lint (run by `just dylint`) rejects the direct forms of a move into a guard and of a copy out of one.
- **A secret heap buffer has its final size.** Allocate it once, hold it in `Zeroizing` or in a type that wipes the whole block on drop, and fill it by index or by `push` into the capacity it reserved. Do not grow it past that capacity, `collect` into it, shrink or reallocate it, because the old block is freed as it is.
- **Nothing else is covered, and public paths pay nothing.** Copies that the compiler makes on the stack, registers, memory of the operating system and memory that a dependency owns are not wiped, and the docs of a type that promises wiping say so. Do not scrub stack frames, add a secret mode to a kernel, give a hasher type a destructor (the `hasher_destructor` lint rejects one from this workspace) or add a wipe to code that public callers run. Merkle hashing, verification and public transcript packets cost what they cost without this section. A `Transcript` always counts as secret.
- **Every secret type and secret operation has a case in `cryptography/wiping`.** A case builds its state from a secret, runs and drops everything, and the test fails if a block freed on the way still depends on the secret. Add the case in the change that adds the type, the operation or the buffer. Run `just test -p commonware-cryptography-wiping` on Linux.
- **An exception is marked in place, with its reason.** Use `#[cfg_attr(dylint_lib = "moved_secret", allow(moved_secret))]` on the statement, the field or the function when a lint rejects code that has no better form, such as a key that a dependency returns by value. No lint sees a secret that never gets a guard. That stays with the author, the review and the wiping cases.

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

Tests run on 64-bit targets except for the focused `commonware-simd` checks under Wasmtime. Elsewhere, assume a 64-bit `usize` in tests and omit pointer-width guards. Keep the width checks production code needs on supported targets.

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
