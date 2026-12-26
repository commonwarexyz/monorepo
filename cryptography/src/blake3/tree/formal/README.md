# BLAKE3 trees across a strategy, proved in Lean

Claims that `hash_across` and `hash_many` return BLAKE3's digests however a strategy splits the work; see the
[guide](../../../../../formal/README.md).

- [`claims.rs`](claims.rs): the claims.
- [`claims/inputs.rs`](claims/inputs.rs): the messages and the cuts.
- [`environment.rs`](environment.rs): declares the files of `environment/` and takes the definition of BLAKE3 from `commonware-cryptography-blake3`.
- [`environment/backend.rs`](environment/backend.rs): the definition as a `Backend`, and the strategy that splits at given cuts.
- [`environment/harness.rs`](environment/harness.rs): loops and comparisons, and `hash_range`, which stands in for `Input::hash`.
- [`tests.rs`](tests.rs): runs the claims for every set of cuts of small inputs, and compares `hash_range` with `Input::hash`.
