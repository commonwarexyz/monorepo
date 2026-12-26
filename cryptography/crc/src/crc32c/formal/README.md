# CRC-32C, proved in Lean

One claim that the portable and the emulated SIMD implementations agree on a word; see the
[guide](../../../../../formal/README.md).

- [`claims.rs`](claims.rs): the claim.
- [`claims/inputs.rs`](claims/inputs.rs): the CRC state and the word.
- [`tests.rs`](tests.rs): runs the claim on sample words.
