# Rust observations over the PR 6129 storage model

Use sibling checkouts of `cargo-lawful` and `aeneas-models` on the
`main` branch. The checker needs the model binding extension.
From the monorepo root, with the Charon and Aeneas release in [lawful.toml](../../lawful.toml)
and an elan-managed Lake on PATH, run

```sh
cargo build --locked --manifest-path ../cargo-lawful/Cargo.toml
export PATH="$PWD/../cargo-lawful/target/debug:$PATH"
cargo lawful check -p commonware-storage --part creation
just test -p commonware-storage --features fuzzing --lib metadata::lawful
```

The checker extracts the [Rust laws](../../storage/src/metadata/lawful/laws.rs).
The sibling Lake package `aeneas-models/lean` supplies the model and checked-in
extraction from [PR 6129](https://github.com/commonwarexyz/monorepo/pull/6129)
at `24a8aa7e81a4878b21e3f507303ea25c76524c10`. The bindings and proofs are in
`aeneas-models/proofs/CommonwareStorageCreation`.

`Headlines.lean` links [eight Rust postconditions](../../storage/src/metadata/lawful/laws/terms.rs)
to thirteen interface headlines and audits the transitive axioms of all eighteen.
`Closure.lean` also checks the Rust crash closure law and uses the
PR's counterexample to test its guard. Safe runs and late writes remain in Lean.

## Crash closure

The [Rust law](../../storage/src/metadata/lawful/laws.rs) asks whether one
arbitrary candidate disk is possible after completion and, if so, whether it
was already possible before. Aeneas takes the [Completion trait](../../storage/src/metadata/lawful/environment/model.rs)
as a parameter. Lean binds its four methods to the PR's disk operations and
predicates. The binding uses classical decisions for crash membership.

`verdict` proves equivalence to the PR implication for every disk, request,
oracle, remaining request list and candidate. `#check_laws`
checks the specialization using `Disk.complete_crashStates_subset`.
Forcing `stays_within` to return true admits a write on a handle that the
pending open will create. The extracted Rust law then returns false for
the PR's counterexample. The native test uses a one-byte disk fixture.

## Metadata creation

Charon cannot translate the async body of [create](../../storage/src/metadata/lawful/environment/harness.rs).
Aeneas makes this function a field of `commonware_storage.Externals`. The
generated `metadata_created` still performs the entire comparison in Rust's order.

1. `observe` runs the PR operations for keys, get, get_mut and remove, threading
   the store returned by the mutable lookup into removal. It counts the returned
   keys and records whether each operation found an entry.
2. `run_empty` uses `Created.init_empty` from a reboot of the empty disk. The
   representation it yields lets `observe_empty` derive each observation. Failure
   to initialize or complete an observation cannot satisfy the law.
3. `all_healthy` applies this proof to `realCreated` and the PR's extracted operations.
   For every healthy initialization tape and every Aeneas u64 input, the generated
   Rust law returns `ok true`. The bridge converts the key by its natural value and
   checks that the observed length fits Aeneas's usize.
4. `healthy_exists` supplies a tape for a closed specialization. The cargo lawful
   guard `#check_laws` checks its statement and transitive axioms.

`lawful.toml` selects `Creation.fresh` and `Closure.model` as the environment
arguments. Each proof covers all inputs to the extracted law under that binding.
`rejects_nonempty` shows that an arbitrary total external could report one key
and make the creation predicate return false.

## Trust boundary

The bridge interprets the native runner as a healthy run on empty storage. It maps
the Rust partition and codec configuration to the PR's `"metadata"` and unit config,
and `keys().count()` to the length of the model iterator's remaining list. The proof
covers observations through removal. The native executor, iterator implementation,
teardown and correspondence between the two Rust revisions remain outside the proof.
In particular, this branch moved CRC and sync completion code since the PR.

For the other interfaces, Lean supplies the premises, witnesses and observations.
The Rust terms check the resulting values. In particular, Lean selects one view
for every byte of a recovered prefix and decides whole-map equality and torn-copy
exceptions for Metadata. Review these choices alongside the Rust comparisons.
The five [native scripts](../../storage/src/interfaces/lawful/README.md) have
broader proof obligations. For example, the Metadata script stores `Vec<u64>`,
while the PR and the creation harness use `VecU64`, a single framed integer.
