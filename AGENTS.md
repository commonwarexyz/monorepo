# Commonware agent guidance

Commonware is a Rust workspace of high-performance distributed-systems primitives for adversarial environments. Make the smallest complete change that solves the task, and follow nearby code before introducing a new pattern.

## Non-negotiable design constraints

- Treat every externally supplied value as adversarial.
- Correctness is the top priority. Maintainability and style are important, but should not be detrimental to performance.
- Protocol primitives must remain runtime-agnostic. Do not introduce direct `tokio` usage outside runtime-owning code, runtime utilities, command-line paths, benches, or tests. Use the traits in `runtime/src/lib.rs` instead.
- Use `commonware_macros::select!` for concurrent operations. Async trait methods return `impl Future<Output = Result<T, Error>> + Send`; add `Send + 'static` bounds where required.
- Implement core mechanisms and algorithms inside the workspace rather than adding a dependency for them (see [contribution scope](CONTRIBUTING.md#setting-expectations)). On hot paths, prefer `Bytes`, cheap `Arc` clones, and static dispatch over allocations and dynamic dispatch.
- Use `commonware_codec::Buf` for generic readers of serialized values and their decoding helpers, including fixed-size reads and length or padding validation. Use `Input` at input-conversion entry points, then preserve codec `Buf` internally. Decode owned buffers by value. Use `Viewing` to borrow `Bytes` while preserving shared storage for retained fields. Use `Copying` for borrowed byte slices. Retained byte fields decoded through it allocate and copy.
- Use `bytes::Buf` for raw buffer implementations and byte-stream inputs to I/O, encoding, or hashing. Import it as `Buf as _` when its cursor methods must be in scope alongside codec `Buf`.
- Follow the Size Bounds policy in [the codec docs](codec/src/lib.rs). Scalars and length prefixes contribute their encoded types' maximum widths even when validation restricts their values. Caller-supplied limits bound variable contents.
- Namespace strings must be globally unique and have the form `_COMMONWARE_<CRATE>_<OPERATION>`. Changing one is a breaking change.
- Keep unsafe code minimal, prefer safe abstractions, and document every unsafe block with `// SAFETY:`.

## Public API and compatibility

All public APIs need a stability annotation. Use `#[stability(LEVEL)]`, `stability_scope!`, or `stability_mod!`; exported macros require the manual `cfg(not(any(..., commonware_stability_RESERVED)))` form (`WIP` also requires `commonware_stability_WIP`).

- New code is `ALPHA` unless a maintainer asks for `WIP`. A normal build leaves `WIP` out, but builds, tests, and docs run inside this repository include it.
- If you set compiler flags yourself, Cargo drops the repository's stability flag, so add `--cfg commonware_stability_WIP` to keep `WIP` or `--cfg commonware_stability_ALPHA` to build what users get.
- At WIP and ALPHA, breaking API, wire, and storage changes are allowed. Do not add compatibility shims.
- At BETA and above, wire and storage changes require a migration path.
- Run `just check-stability` and, when useful, `just unstable-public` after changing public APIs.
- Add codec conformance coverage for new encoded public types, and regenerate fixtures only for deliberate format changes.

Document public APIs clearly. Use `//!` for module docs, `///` for items, and include `# Examples` or `# Safety` where relevant. Keep comments concise, above the code they explain, and use plain ASCII characters. Do not describe implementation-specific behavior on a trait definition. [Comments and docs](#comments-and-docs) has more rules.

## Tests and validation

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
just fix-fmt                      # apply formatting fixes
just pre-pr                       # before opening a PR
```

The `just` recipes use the pinned toolchains; [Development workflow](CONTRIBUTING.md#development-workflow) explains how to override them or run without rustup.

Avoid a workspace build or test unless the change needs it. For platform-specific runtime changes, also run the applicable io_uring checks on Linux. Run `just udeps` after dependency changes, the WASM build after cryptography/utils/storage changes, and `just test-no-std` after changes to crates with a `std` feature. After adding unsafe code, place its tests in the `miri` test group (`#[commonware_macros::test_group("miri")]` on the test module or function) and run `just miri -p <crate>`.

Async protocol tests must use the deterministic runtime. Use `commonware_utils::test_rng()` or `TestRng::new(seed)` rather than entropy-backed RNGs. Test recovery and malicious-input paths where they apply.

## Local conventions

- Keep `mod.rs` minimal, use `cfg_if!` for platform-specific implementations, and put imports at module scope.
- Use `thiserror` for error types. Do not print a `source` field in the `#[error]` message: tools that print the error chain already show the cause.
- Give each component that registers metrics its own child context. Two registrations of one name on one context share handles.
- Label runtime actors with `context.child(...)`; use `context.shared(true).spawn()` for CPU-intensive work in async code.
- Per-peer gauges report current state, so remove a peer's entry when that state ends, such as when it leaves the tracked set, disconnects, or is unblocked. Per-peer counters record history and keep their entries.
- When diagnosing a bug, add a failing test before claiming the cause. Mutable storage-operation failures are fatal: do not keep using that database instance or report its inconsistent state as a defect.
- Storage handles and runtime writers take `self` on asynchronous methods that mutate storage and return it on success, so an error or a dropped future destroys it. A method may borrow instead when a failure leaves its receiver unchanged or permanently failed. Synchronous methods that perform no I/O borrow.

## Comments and docs

- Comments describe how the code functions today, not how it compares to earlier code or to the change that wrote them. Do not write "now", "no longer", "instead of", "used to", or "after this PR" to compare with earlier code. The PR description records the change.
- When a change alters behavior or renames a concept, update every doc, comment, and test name that describes it. Search for the old term before review.
- State each invariant once, on the item that owns it, and link to that item from other places.
- Use one term for each concept. Use only terms that the repository defines.
- Keep a doc comment about as long as the docs near it. Put detail on the item or variant it explains.
- Document what a caller must know: `# Panics`, configuration that must match on every peer, resources that a value keeps open (blobs, file descriptors, disk space), and operations that are not atomic across a crash.
- If code looks wrong but is correct, write why in a comment, so that nobody "fixes" it. If a trade-off accepts a weakness, document the weakness.

## Invariants and tests

- Make a broken invariant fail loudly. Use `assert!` instead of `debug_assert!` when the check is cheap and a violation in a release build gives a wrong result without a sign. Prefer types, witnesses, and compile-time assertions (e.g. `!Send`) that make misuse fail to compile.
- Remove error paths that cannot occur, and bounds, derives, and parameters that the code does not need.
- A test must fail when the mechanism it covers is removed or weakened. Assert the specific error or value (e.g. `-EPIPE`, not any `Err`). For a limit, check that the test fails when the limit changes by one.
- Run each test on every variant that the change touches (e.g. ordered and unordered, standard and coding). Prefer one generic case to a copy for each variant.
- Make fuzzers and `Arbitrary` implementations generate adversarial inputs (e.g. small-order points and non-canonical encodings), not only values built from valid ones.

## Pull requests and review

- Write PR descriptions in DRY [Simplified Technical English](https://www.asd-ste100.org/): short sentences, active voice, one meaning per word, and each fact stated once. Link generously to source code, pinned to a commit, for concepts unique to this repository.
- Before opening a PR for review, rebase its commits into logical chunks so reviewers can read one commit at a time. PRs are squash-merged, so only the PR title and description reach `main`. Make a change its own PR, stacked on any PR it needs, if `main` can take it alone and someone may want to accept, revert, or bisect it alone. Otherwise, make it its own commit if a reviewer can check it alone.
- Support a performance claim with interleaved runs against `main`. Measure the case that the change targets.
- For a breaking change, add each label that applies: `breaking-api`, `breaking-format`, or `breaking-metric`. Tell callers what to change. Pin links to docs.rs to a release.
- To move a stacked PR onto `main`, rebase it. If you only change the base in GitHub, the commits of the lower PR stay in the diff.
- Answer each review thread. Say what changed, cite the commit, and name the test that covers it. If you do not apply a suggestion, say why. If a review shows that the PR description is wrong, correct the description.

## Task-specific guides

Read the relevant guide only when the task needs it:

- [Contributor workflow](CONTRIBUTING.md#development-workflow)
- [Benchmark authoring and naming](CONTRIBUTING.md#benchmark-authoring)
- [Tracing spans](CONTRIBUTING.md#tracing-spans)
- [Deterministic runtime and recovery tests](runtime/TESTING.md)
- [Simulated network tests](p2p/TESTING.md)
- [Storage tests](storage/TESTING.md)
- [Conformance tests](conformance/TESTING.md)

The root [README](README.md) lists primitives, examples, stability-level definitions, and product documentation.
