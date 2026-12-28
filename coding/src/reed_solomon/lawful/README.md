# Reed-Solomon coding scheme, proved in Lean

Laws about a model of the scheme, of which only `check` is proved to match production, while tests
compare `encode` and `decode`; see the [guide](../../../../lawful/README.md).

- [`laws.rs`](laws.rs): the laws.
- [`laws/inputs.rs`](laws/inputs.rs): what each law quantifies over.
- [`laws/terms.rs`](laws/terms.rs): what the laws are stated in, such as what a collision is.
- [`laws/attacker.rs`](laws/attacker.rs): the shards and commitments the adversary hands out.
- [`environment.rs`](environment.rs): declares the files of `environment/`.
- [`environment/rules.rs`](environment/rules.rs): the model of `encode`, `check` and `decode`.
- [`environment/model.rs`](environment/model.rs): the hash, commitment and erasure code the model runs on.
- [`environment/model/code.rs`](environment/model/code.rs): the erasure code as a table of codewords, and the two assumptions about it.
- [`environment/production.rs`](environment/production.rs): production's hasher and Merkle tree, on which `check` is compared.
- [`environment/harness.rs`](environment/harness.rs): runs the model on lists of shards.
- [`fuzz.rs`](fuzz.rs): runs the laws, and compares the model with production, under a fuzzer.
- [`tests.rs`](tests.rs): runs the laws and that comparison on fixed inputs.
