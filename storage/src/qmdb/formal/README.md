# QMDB, proved in Lean

Claims about keyless operations, the floor walk, index chains and exclusion proofs; see the
[guide](../../../../formal/README.md).

## Keyless operations

- [`claims.rs`](claims.rs): the claims about encodings and what a proof of an operation binds.
- [`claims/inputs.rs`](claims/inputs.rs): what each claim quantifies over.
- [`claims/terms.rs`](claims/terms.rs): what the claims are stated in, such as when a value codec is not prefix-free.
- [`claims/attacker.rs`](claims/attacker.rs): the proofs the adversary sends.
- [`environment.rs`](environment.rs): declares the files of `environment/`.
- [`environment/harness.rs`](environment/harness.rs): writes operations through production's `Write`.
- [`fuzz.rs`](fuzz.rs): runs the claims under the `qmdb_keyless_operations` fuzz target.
- [`tests.rs`](tests.rs): runs the claims on proofs of one-operation databases.

## Floor walk

- [`claims.rs`](../floor/formal/claims.rs): the claim that the floor never passes an update the walk did not decide.
- [`claims/inputs.rs`](../floor/formal/claims/inputs.rs): what the claim quantifies over.
- [`claims/terms.rs`](../floor/formal/claims/terms.rs): what the claim is stated in.
- [`environment.rs`](../floor/formal/environment.rs): declares the files of `environment/`.
- [`environment/harness.rs`](../floor/formal/environment/harness.rs): drives production's `Walk` as a batch does.
- [`fuzz.rs`](../floor/formal/fuzz.rs): runs the claim under the `qmdb_formal` fuzz target.
- [`tests.rs`](../floor/formal/tests.rs): runs the claim on every small walk.

## Index chains

- [`claims.rs`](../../index/formal/claims.rs): the claims about visiting, updating, inserting into and deleting from a chain.
- [`claims/inputs.rs`](../../index/formal/claims/inputs.rs): what each claim quantifies over.
- [`claims/terms.rs`](../../index/formal/claims/terms.rs): what the claims are stated in.
- [`environment.rs`](../../index/formal/environment.rs): declares the files of `environment/`.
- [`environment/harness.rs`](../../index/formal/environment/harness.rs): drives production's `Cursor` and `Values` on one chain.
- [`fuzz.rs`](../../index/formal/fuzz.rs): runs the claims under the `qmdb_formal` fuzz target.
- [`tests.rs`](../../index/formal/tests.rs): runs the claims on every small chain.

## Exclusion proofs

- [`claims.rs`](../current/ordered/formal/claims.rs): the claims about production's `ExclusionProof::verify`.
- [`claims/inputs.rs`](../current/ordered/formal/claims/inputs.rs): what each claim quantifies over.
- [`claims/terms.rs`](../current/ordered/formal/claims/terms.rs): what the claims are stated in, such as when active updates are linked.
- [`environment.rs`](../current/ordered/formal/environment.rs): declares the files of `environment/`.
- [`environment/harness.rs`](../current/ordered/formal/environment/harness.rs): runs `verify` on each active update.
- [`fuzz.rs`](../current/ordered/formal/fuzz.rs): runs the claims under the `qmdb_formal` fuzz target.
- [`tests.rs`](../current/ordered/formal/tests.rs): runs the claims on every small database and on commits.
