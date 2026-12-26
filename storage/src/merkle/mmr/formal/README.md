# The MMR as a Merkle family, proved in Lean

That production's MMR meets what the [claims about Merkle proofs](../../formal/README.md) assume of a
family; see the [guide](../../../../../formal/README.md).

- [`claims.rs`](claims.rs): the claims.
- [`claims/inputs.rs`](claims/inputs.rs): what each claim quantifies over.
- [`claims/terms.rs`](claims/terms.rs): which nodes there are and which have children.
- [`environment.rs`](environment.rs): declares the files of `environment/`.
- [`environment/model.rs`](environment/model.rs): makes the MMR a family of those claims.
