# QMDB, proved in Lean

Laws about keyless operations, the floor walk, index chains and exclusion proofs; see the
[guide](../../../../lawful/README.md).

## Keyless operations

- [`laws.rs`](laws.rs): the laws about encodings and what a proof of an operation binds.
- [`laws/inputs.rs`](laws/inputs.rs): what each law quantifies over.
- [`laws/terms.rs`](laws/terms.rs): what the laws are stated in, such as when a value codec is not prefix-free.
- [`laws/attacker.rs`](laws/attacker.rs): the proofs the adversary sends.
- [`environment.rs`](environment.rs): declares the files of `environment/`.
- [`environment/harness.rs`](environment/harness.rs): writes operations through production's `Write`.
- [`fuzz.rs`](fuzz.rs): runs the laws under the `qmdb_keyless_operations` fuzz target.
- [`tests.rs`](tests.rs): runs the laws on proofs of one-operation databases.

## Floor walk

- [`laws.rs`](../floor/lawful/laws.rs): the law that the floor never passes an update the walk did not decide.
- [`laws/inputs.rs`](../floor/lawful/laws/inputs.rs): what the law quantifies over.
- [`laws/terms.rs`](../floor/lawful/laws/terms.rs): what the law is stated in.
- [`environment.rs`](../floor/lawful/environment.rs): declares the files of `environment/`.
- [`environment/harness.rs`](../floor/lawful/environment/harness.rs): drives production's `Walk` as a batch does.
- [`fuzz.rs`](../floor/lawful/fuzz.rs): runs the law under the `qmdb_lawful` fuzz target.
- [`tests.rs`](../floor/lawful/tests.rs): runs the law on every small walk.

## Index chains

- [`laws.rs`](../../index/lawful/laws.rs): the laws about visiting, updating, inserting into and deleting from a chain.
- [`laws/inputs.rs`](../../index/lawful/laws/inputs.rs): what each law quantifies over.
- [`laws/terms.rs`](../../index/lawful/laws/terms.rs): what the laws are stated in.
- [`environment.rs`](../../index/lawful/environment.rs): declares the files of `environment/`.
- [`environment/harness.rs`](../../index/lawful/environment/harness.rs): drives production's `Cursor` and `Values` on one chain.
- [`fuzz.rs`](../../index/lawful/fuzz.rs): runs the laws under the `qmdb_lawful` fuzz target.
- [`tests.rs`](../../index/lawful/tests.rs): runs the laws on every small chain.

## Exclusion proofs

- [`laws.rs`](../current/ordered/lawful/laws.rs): the laws about production's `ExclusionProof::verify`.
- [`laws/inputs.rs`](../current/ordered/lawful/laws/inputs.rs): what each law quantifies over.
- [`laws/terms.rs`](../current/ordered/lawful/laws/terms.rs): what the laws are stated in, such as when active updates are linked.
- [`environment.rs`](../current/ordered/lawful/environment.rs): declares the files of `environment/`.
- [`environment/harness.rs`](../current/ordered/lawful/environment/harness.rs): runs `verify` on each active update.
- [`fuzz.rs`](../current/ordered/lawful/fuzz.rs): runs the laws under the `qmdb_lawful` fuzz target.
- [`tests.rs`](../current/ordered/lawful/tests.rs): runs the laws on every small database and on commits.
