# Emulated SIMD backends, proved in Lean

One law that the emulated backends agree; see the [guide](../../../lawful/README.md).

- [`laws.rs`](laws.rs): the law.
- [`laws/inputs.rs`](laws/inputs.rs): the lane value.
- [`laws/terms.rs`](laws/terms.rs): the operation the backends run.
- [`tests.rs`](tests.rs): runs the law on sample values.
