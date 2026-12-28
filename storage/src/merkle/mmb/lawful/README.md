# The MMB as a Merkle family, proved in Lean

That production's MMB meets what the [laws about Merkle proofs](../../lawful/README.md) assume of a
family; see the [guide](../../../../../lawful/README.md).

- [`laws.rs`](laws.rs): the laws.
- [`laws/inputs.rs`](laws/inputs.rs): what each law quantifies over.
- [`laws/terms.rs`](laws/terms.rs): which nodes there are and which have children.
- [`environment.rs`](environment.rs): declares the files of `environment/`.
- [`environment/harness.rs`](environment/harness.rs): the peaks of production's MMB.
- [`environment/model.rs`](environment/model.rs): makes the MMB a family of those laws.
