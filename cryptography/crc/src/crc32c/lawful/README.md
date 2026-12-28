# CRC-32C, proved in Lean

One law that the portable and the emulated SIMD implementations agree on a word; see the
[guide](../../../../../lawful/README.md).

- [`laws.rs`](laws.rs): the law.
- [`laws/inputs.rs`](laws/inputs.rs): the CRC state and the word.
- [`tests.rs`](tests.rs): runs the law on sample words.
