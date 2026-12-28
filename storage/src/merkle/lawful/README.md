# Merkle proofs, proved in Lean

Laws about production's public range and multi-proof verifiers and its range prover; see the
[guide](../../../../lawful/README.md).

- [`laws.rs`](laws.rs): the laws.
- [`laws/inputs.rs`](laws/inputs.rs): what each law quantifies over.
- [`laws/terms.rs`](laws/terms.rs): what the laws are stated in, such as what a collision is.
- [`laws/attacker.rs`](laws/attacker.rs): the proofs the adversary sends.
- [`environment.rs`](environment.rs): declares the files of `environment/`.
- [`environment/model.rs`](environment/model.rs): the honest structure and its proofs.
- [`environment/model/family.rs`](environment/model/family.rs): what the laws assume of a family, which the laws of
  [the MMR](../mmr/lawful/laws.rs) and [the MMB](../mmb/lawful/laws.rs) prove of production's.
- [`environment/proof.rs`](environment/proof.rs): a reconstruction of the root of a proof, which production does not run.
- [`environment/proof/element.rs`](environment/proof/element.rs): the geometry and hashing that the reconstructions share.
- [`environment/proof/range.rs`](environment/proof/range.rs): the reconstruction from a range proof.
- [`environment/proof/multi.rs`](environment/proof/multi.rs): the reconstruction from a multi-proof.
- [`environment/extract.rs`](environment/extract.rs): the searches for the collisions that the laws report.
- [`environment/extract/single.rs`](environment/extract/single.rs): the reconstruction from one element that a search runs.
- [`fuzz.rs`](fuzz.rs): runs the laws under the `proofs_malleability` fuzz target.
- [`tests.rs`](tests.rs): runs the laws on production's MMR and MMB.
