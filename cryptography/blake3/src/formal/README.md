# BLAKE3, proved in Lean

Claims that this crate's one-shot, keyed, streaming and subtree hashing returns what a short
definition of BLAKE3 returns; see the [guide](../../../../formal/README.md).

- [`claims.rs`](claims.rs): the claims.
- [`claims/inputs.rs`](claims/inputs.rs): what each claim quantifies over.
- [`environment/model.rs`](environment/model.rs): the definition of BLAKE3, which shares no code with production.
- [`environment/harness.rs`](environment/harness.rs): the concatenation of updates, comparisons and the conditions on inputs.
- [`tests.rs`](tests.rs): runs the claims, and compares the definition with the `blake3` crate.
