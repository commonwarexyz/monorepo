# Merkle proofs, proved in Lean

Claims about production's public range and multi-proof verifiers and its range prover; see the
[guide](../../../../formal/README.md).

- [`claims.rs`](claims.rs): the claims.
- [`claims/inputs.rs`](claims/inputs.rs): what each claim quantifies over.
- [`claims/terms.rs`](claims/terms.rs): what the claims are stated in, such as what a collision is.
- [`claims/attacker.rs`](claims/attacker.rs): the proofs the adversary sends.
- [`environment.rs`](environment.rs): declares the files of `environment/`.
- [`environment/model.rs`](environment/model.rs): the honest structure and its proofs.
- [`environment/model/family.rs`](environment/model/family.rs): what the claims assume of a family, which the claims of
  [the MMR](../mmr/formal/claims.rs) and [the MMB](../mmb/formal/claims.rs) prove of production's.
- [`environment/proof.rs`](environment/proof.rs): a reconstruction of the root of a proof, which production does not run.
- [`environment/proof/element.rs`](environment/proof/element.rs): the geometry and hashing that the reconstructions share.
- [`environment/proof/range.rs`](environment/proof/range.rs): the reconstruction from a range proof.
- [`environment/proof/multi.rs`](environment/proof/multi.rs): the reconstruction from a multi-proof.
- [`environment/extract.rs`](environment/extract.rs): the searches for the collisions that the claims report.
- [`environment/extract/single.rs`](environment/extract/single.rs): the reconstruction from one element that a search runs.
- [`fuzz.rs`](fuzz.rs): runs the claims under the `proofs_malleability` fuzz target.
- [`tests.rs`](tests.rs): runs the claims on production's MMR and MMB.
